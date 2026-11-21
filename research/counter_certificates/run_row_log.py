"""Immutable RSA run proofs for the wide rows of the original-cut versioned log."""

from dataclasses import replace

import external_prefix_caps as caps
import immutable_run_forest as forest
from packed_digit_runs import require
import versioned_slot_log as log


class Profile(log.Profile):
    def __init__(self, source, backend, horizon):
        self.policy, self.initial_vm = source.policy, source.initial_vm
        self.directory, self.ctx = source.directory, source.ctx
        self.forest = forest.Profile(backend, self.ctx, horizon)
        self.suite = self.forest.context

    def genesis(self):
        cp = super().genesis()
        # At count one the single run and single occupied header commit to the sentinel.
        run = self.forest.run_name(1, (cp.row_root,))
        header = self.forest.header_name(1, 1, (run,))
        root = self.forest.pin(1, self.forest.link(1, header, self.forest.end))
        return replace(cp, row_root=root.root)

    def read_rows(self, old, leaves, proofs):
        require(type(proofs) is list and len(proofs) == len(leaves), "incorrect number of old run proofs")
        pin = forest.Pin(old.row_count, old.row_root)
        for i, proof in zip(sorted(leaves), proofs, strict=True):
            require(forest.read(self.forest, pin, i, proof) == leaves[i], "different old wide row")

    def extend_rows(self, old, rows, proofs):
        require(type(proofs) is list and len(proofs) == len(rows), "incorrect number of new run proofs")
        pin = forest.Pin(old.row_count, old.row_root)
        for row, proof in zip(rows, proofs, strict=True):
            pin = forest.advance(self.forest, pin, self.row_leaf(row.wire()), proof)
        return pin.root

    def read_row(self, cut, ordinal, leaf, path):
        require(len(path) == 1 and forest.read(self.forest, forest.Pin(cut.row_count, cut.row_root),
                                               ordinal, path[0]) == leaf, "different queried wide row")


class Comparison:
    """Replay identical checked source statements with just the immutable-row authentication changed."""

    def __init__(self, p, writer, old_cuts, frames, hash_packets):
        self.profile = p
        self.archive = forest.Archive(p.forest)
        leaf = p.row_leaf(log.Row(0, 1, None, None, None).wire())
        first, _ = self.archive.append(leaf)
        cp = p.genesis()
        require(first.root == cp.row_root, "different sentinel")
        self.by_size = {0: cp}
        self.costs = []
        self.packets = []
        for native, frame, packet in zip(old_cuts[1:], frames, hash_packets, strict=True):
            fields = caps.decode(packet)
            fields[5] = [self.archive.opening(cp.row_count, i) for i in sorted(e[0] for e in fields[4])]
            tapes = []
            for body in writer.bodies[cp.row_count:native.row_count]:
                _, tape = self.archive.append(p.row_leaf(body))
                tapes.append(tape)
            fields[7] = tapes
            proof = caps.encode(fields)
            new = log.verify(p, cp, frame, proof)
            require(new == replace(native, row_root=self.archive.cuts[-1].root), "source or directory disagreement")
            self.by_size[new.size] = new
            self.costs.append(dict(old_rows=len(fields[5]), verified_appends=len(tapes),
                                   row_membership_bytes=sum(map(len, fields[5])), row_append_bytes=sum(map(len, tapes))))
            self.packets.append(proof)
            cp = new

    def query(self, native, original_size, original, bridge, label, low, high, latest, hash_packet):
        cp = self.by_size[native.size]
        fields = caps.decode(hash_packet)
        fields[4] = [self.archive.opening(cp.row_count, fields[2])]
        return log.read_original(self.profile, cp, original_size, original, bridge, label, low, high,
                                 latest, caps.encode(fields))
