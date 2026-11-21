"""Immutable RSA run proofs for the wide rows of the original-cut versioned log."""

from dataclasses import replace

import external_prefix_caps as caps
import immutable_run_forest as forest
import packed_page_store as pages
from packed_digit_runs import require
from rfc_catalog_query import consistency_path,verify_consistency
import versioned_slot_log as log


class Profile(log.Profile):
    def __init__(self, source, backend, horizon, *, engine=forest):
        self.policy, self.initial_vm = source.policy, source.initial_vm
        self.directory, self.ctx = source.directory, source.ctx
        self.engine = engine
        self.forest = engine.Profile(backend, self.ctx, horizon)
        self.suite = self.forest.context

    def genesis(self):
        cp = super().genesis()
        archive = self.engine.Archive(self.forest)
        empty = archive.cuts[0]
        _, proof = archive.append(cp.row_root)
        root = self.engine.advance(self.forest, empty, cp.row_root, proof)
        return replace(cp, row_root=root.root)

    def read_rows(self, old, leaves, proofs):
        require(type(proofs) is list and len(proofs) == len(leaves), "incorrect number of old run proofs")
        pin = self.engine.Pin(old.row_count, old.row_root)
        for i, proof in zip(sorted(leaves), proofs, strict=True):
            require(self.engine.read(self.forest, pin, i, proof) == leaves[i], "different old wide row")

    def extend_rows(self, old, rows, proofs):
        require(type(proofs) is list and len(proofs) == len(rows), "incorrect number of new run proofs")
        pin = self.engine.Pin(old.row_count, old.row_root)
        for row, proof in zip(rows, proofs, strict=True):
            pin = self.engine.advance(self.forest, pin, self.row_leaf(row.wire()), proof)
        return pin.root

    def read_row(self, cut, ordinal, leaf, path):
        require(len(path) == 1 and self.engine.read(self.forest, self.engine.Pin(cut.row_count, cut.row_root),
                                                   ordinal, path[0]) == leaf, "different queried wide row")


class PackedProfile(Profile):
    def __init__(self, source, backend, horizon, *, engine=forest):
        super().__init__(source, backend, horizon, engine=engine)
        self.pages = pages.Profile(backend, self.ctx, horizon, self.directory.bits, self.directory.levels, engine=engine)
        self.suite = caps.hashed(b"dualRun1", self.forest.context, self.pages.forest.context)

    def genesis(self):
        cp = super().genesis()
        archive = pages.Archive(self.pages)
        old = archive.pin
        proof = archive.append(0)
        return replace(cp, index=self.pages.advance(old, 0, proof))

    def read_versions(self, pin, ids, packet):
        return {slot: opened[0] for slot, opened in self.pages.read_paths(pin, ids, packet).items()}

    def read_version(self, pin, slot, packet):
        return self.pages.read_paths(pin, [slot], packet)[slot][0]

    def change_version(self, pin, slot, packet):
        return self.pages.advance(pin, slot, packet)


class Comparison:
    """Replay identical checked source statements with just the immutable-row authentication changed."""

    def __init__(self, p, writer, old_cuts, frames, hash_packets):
        self.profile = p
        self.archive = p.engine.Archive(p.forest)
        leaf = p.row_leaf(log.Row(0, 1, None, None, None).wire())
        first, _ = self.archive.append(leaf)
        cp = p.genesis()
        require(first.root == cp.row_root, "different sentinel")
        self.by_size = {0: cp}
        self.pages = pages.Archive(p.pages) if isinstance(p, PackedProfile) else None
        if self.pages:
            self.pages.append(0)
            require(self.pages.pin == cp.index, "different numeric sentinel")
        self.costs = []
        self.packets = []
        for native, frame, packet in zip(old_cuts[1:], frames, hash_packets, strict=True):
            fields = caps.decode(packet)
            fields[5] = [self.archive.opening(cp.row_count, i) for i in sorted(e[0] for e in fields[4])]
            tapes, changes = [], []
            if self.pages:
                _, fields[3] = self.pages.paths(cp.index, fields[2])
            for body in writer.bodies[cp.row_count:native.row_count]:
                _, tape = self.archive.append(p.row_leaf(body))
                tapes.append(tape)
                if self.pages:
                    changes.append(self.pages.append(log.Row.parse(body, native).slot))
            fields[7] = tapes
            if self.pages:
                fields[8] = changes
            proof = caps.encode(fields)
            new = log.verify(p, cp, frame, proof)
            expected = replace(native, row_root=self.archive.cuts[-1].root, index=self.pages.pin if self.pages else native.index)
            require(new == expected, "source or directory disagreement")
            self.by_size[new.size] = new
            self.costs.append(dict(old_rows=len(fields[5]), verified_appends=len(tapes),
                                   row_membership_bytes=sum(map(len, fields[5])), row_append_bytes=sum(map(len, tapes))))
            if self.pages:
                self.costs[-1].update(packed_page_bytes=p.pages.page_bytes, cumulative_pages=self.pages.p.inner(new.index).count,
                                      version_opening_bytes=len(caps.encode(fields[3])), version_update_bytes=len(caps.encode(changes)))
            self.packets.append(proof)
            cp = new

    def row_opening(self, native, hash_fields):
        cp = self.by_size[native.size]
        fields = list(hash_fields)
        fields[4] = [self.archive.opening(cp.row_count, fields[2])]
        if self.pages:
            _, fields[1] = self.pages.paths(cp.index, [fields[0]])
        return fields

    def query(self, native, original_size, original, bridge, label, low, high, latest, hash_packet):
        cp = self.by_size[native.size]
        fields = caps.decode(hash_packet)
        fields[:5] = self.row_opening(native,fields[:5])
        return log.read_original(self.profile, cp, original_size, original, bridge, label, low, high,
                                 latest, caps.encode(fields))

    def archive_prefix(self, source, old_size, new_size):
        old, new = self.by_size[old_size], self.by_size[new_size]
        rows = self.archive.consistency(old.row_count, new.row_count)
        fields = [self.profile.suite, list(consistency_path(source.at(new_size), old_size)), rows]
        if self.pages:
            root = self.pages.p
            fields.append(self.pages.store.consistency(root.inner(old.index).count, root.inner(new.index).count))
        return caps.encode(fields)


def check_archive_prefix(p, old, new, packet):
    """Check preservation of the original RFC and immutable archives; caller also authenticates source semantics."""
    p.valid(old)
    p.valid(new)
    require(old.size <= new.size and old.used <= new.used and old.row_count <= new.row_count and
            (old.size != new.size or old == new), "invalid log extension endpoints")
    wire = caps.decode(packet)
    packed = isinstance(p, PackedProfile)
    require(type(wire) is list and len(wire) == 3+int(packed) and wire[0] == p.suite and type(wire[1]) is list,
            "invalid original/archive consistency packet")
    verify_consistency(old.size, new.size, old.raw, new.raw, tuple(wire[1]))
    p.engine.check_consistency(p.forest, p.engine.Pin(old.row_count,old.row_root),
                               p.engine.Pin(new.row_count,new.row_root), wire[2])
    if packed:
        p.engine.check_consistency(p.pages.forest, p.pages.inner(old.index), p.pages.inner(new.index), wire[3])
