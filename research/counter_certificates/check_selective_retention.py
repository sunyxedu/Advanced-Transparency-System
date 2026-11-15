#!/usr/bin/env python3
"""Immutable proof storage for the selective index; no timing/security claim.

The current producer discards old page/header containers. Detached queries
use captured hash preimages and an explicit entry-coordinate index. Python
dictionaries and the imported private predecessor remain runtime oracles.
"""

import argparse
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import random

import check_selective_buffer_tree as radix
import check_selective_packed_buffer as packed


LONG = b'long-child-v1\x00'
BASE_LEDGER = packed.Ledger


class Reader:
    def __init__(self, p, body):
        self.p, self.body, self.at = p, body, 0

    def take(self, size):
        end = self.at+size
        assert end <= len(self.body)
        result, self.at = self.body[self.at:end], end
        return result

    def word(self):
        return int.from_bytes(self.take(self.p.word_bytes), 'big')

    def words(self, count):
        return tuple(self.word() for _ in range(count))

    def digest(self):
        return self.take(self.p.digest_bytes)

    def done(self):
        assert self.at == len(self.body)


def short_header(p, body):
    r = Reader(p, body)
    values = r.words(5)
    pages = []
    for _ in range(2):
        owner, page, full, length = r.words(4)
        pages.append(packed.Descriptor(owner, page, full, r.digest(), length, r.digest()))
    r.done()
    return packed.Header(*values, tuple(pages))


def long_header(p, body):
    r = Reader(p, body)
    values = r.words(4)
    pages = tuple(radix.LongPage(*r.words(3), r.digest()) for _ in range(2))
    r.done()
    return radix.DirectoryHeader(*values, pages)


def node_header(p, body):
    r = Reader(p, body)
    owner, hid, level, lo, span, high, short, long = r.words(8)
    result = radix.NodeHeader(owner, hid, level, lo, span, high,
                              short, r.digest(), long, r.digest())
    r.done()
    return result


def entry(p, body):
    r = Reader(p, body)
    if body.startswith(LONG):
        assert r.take(len(LONG)) == LONG
        owner, page, ordinal, slot, present = r.words(5)
        child = radix.Ref(*r.words(2), r.digest())
        assert present in (0, 1)
        if not present:
            assert child == radix.Ref(0, 0, p.nil)
        result = radix.LongField(owner, page, ordinal, slot, child if present else None)
    else:
        owner, page, ordinal, length = r.words(4)
        assert 0 < length <= p.t
        fields = []
        for _ in range(length):
            slot, present, key, row = r.words(4)
            assert present in (0, 1)
            assert present or (key, row) == (0, 0)
            fields.append(packed.Field(slot, key if present else None, row if present else None))
        result = packed.Chunk(owner, page, ordinal, tuple(fields))
    r.done()
    return result


def coordinate(value):
    if type(value) is radix.LongField:
        return ('long', value.owner, value.page, value.ordinal)
    assert type(value) is packed.Chunk
    return ('short', value.owner, value.page, value.ordinal, len(value.fields))


@dataclass(frozen=True)
class Object:
    uid: int
    tag: bytes
    body: bytes


@dataclass(frozen=True)
class EntryLocation:
    hashed: bytes
    obj: Object


class Store:
    def __init__(self, p=None):
        self.p = p
        self.young, self.frozen = {}, {}
        self.young_entries, self.frozen_entries = {}, {}
        self.next_uid = 0
        self.work = Counter()

    def get(self, hashed, tag=None):
        self.work['object_reads'] += 1
        obj = self.frozen.get(hashed)
        if obj is None:
            obj = self.young[hashed]
        assert tag is None or obj.tag == tag
        return obj

    def add(self, tag, body, hashed):
        if tag == b'selective-radix-checkpoint-v1':
            return  # All original checkpoint metadata is retained separately.
        old = self.frozen.get(hashed) or self.young.get(hashed)
        if old is not None:
            assert (old.tag, old.body) == (tag, body)
            self.work['duplicate_hashes'] += 1
            return
        assert hashed != self.p.nil
        obj = Object(self.next_uid, tag, body)
        self.next_uid += 1
        self.young[hashed] = obj
        if tag == b'entry':
            key = coordinate(entry(self.p, body))
            assert key not in self.young_entries and key not in self.frozen_entries
            self.young_entries[key] = EntryLocation(hashed, obj)
        self.work['allocated_objects'] += 1
        self.work['allocated_body_bytes'] += len(body)
        self.work['maximum_body_bytes'] = max(self.work['maximum_body_bytes'], len(body))

    def entry_location(self, key):
        self.work['coordinate_reads'] += 1
        location = self.frozen_entries.get(key)
        return self.young_entries[key] if location is None else location

    def entry_at(self, key):
        location = self.entry_location(key)
        self.work['object_reads'] += 1
        assert location.obj.tag == b'entry'
        return location.hashed, entry(self.p, location.obj.body)

    def short_field_at(self, key, offset):
        """Private four-word advice; final proofs still open the full chunk.

        The coordinate was validated when indexed. Access its direct object
        reference without reading a digest or decoding the other t-1 fields.
        Expected dictionary time is a separate premise, not a Python timing.
        """
        assert key[0] == 'short' and 0 <= offset < key[4]
        obj = self.entry_location(key).obj
        r = Reader(self.p, obj.body)
        r.at = (4+4*offset)*self.p.word_bytes
        slot, present, field_key, row = r.words(4)
        assert present == 1
        self.work['short_probe_calls'] += 1
        self.work['short_probe_words'] += 4
        return packed.Field(slot, field_key, row)

    def audit_coordinate_objects(self):
        count = 0
        for arena, index in ((self.frozen, self.frozen_entries),
                             (self.young, self.young_entries)):
            for key, location in index.items():
                assert arena[location.hashed] is location.obj
                assert location.obj.tag == b'entry'
                assert coordinate(entry(self.p, location.obj.body)) == key
                count += 1
        return count

    def detached(self):
        other = Store(self.p)
        other.young, other.frozen = dict(self.young), dict(self.frozen)
        other.young_entries, other.frozen_entries = dict(self.young_entries), dict(self.frozen_entries)
        other.next_uid = self.next_uid
        return other

    def children(self, obj, seen_directories=None, stop_frozen=False):
        p, tag, body = self.p, obj.tag, obj.body
        if tag == b'entry':
            return ()  # Long payload refs are deliberately NOT generic edges.
        if tag == b'leaf':
            assert len(body) == p.digest_bytes
            return (body,)
        if tag == b'node':
            assert len(body) == 3*p.digest_bytes
            return tuple(body[i*p.digest_bytes:(i+1)*p.digest_bytes] for i in range(3))
        if tag == b'list':
            r = Reader(p, body)
            r.word()
            result = (r.digest(), r.digest())
            r.done()
            return result
        if tag == b'header':
            h = short_header(p, body)
            return tuple(x for page in h.pages for x in (page.root, page.tail_hash))
        if tag == b'long-directory-v1':
            return tuple(page.root for page in long_header(p, body).pages)
        assert tag == b'selective-radix-node-v1'
        h = node_header(p, body)
        result = [h.pending_root, h.directory_root]
        if stop_frozen and h.directory_root in self.frozen:
            return result
        if seen_directories is not None:
            if h.directory_root in seen_directories:
                return result
            seen_directories.add(h.directory_root)
        directory = long_header(p, self.get(h.directory_root, b'long-directory-v1').body)
        for slot in range(p.b):
            if not directory.present & (1 << slot):
                continue
            code, ordinal = directory.selected(p, slot)
            desc = directory.pages[code]
            _, field = self.entry_at(('long', desc.owner, desc.page, ordinal))
            assert field.slot == slot and field.child is not None and ordinal < desc.prefix
            result.append(field.child.root)
            self.work['selected_child_reads'] += 1
        return result

    def audit_creation_order(self):
        """Test oracle only: not part of freezing or the collector work bound."""
        for obj in self.young.values():
            for hashed in self.children(obj):
                if hashed != self.p.nil:
                    assert self.get(hashed).uid < obj.uid

    def freeze(self):
        assert not self.frozen
        self.frozen, self.frozen_entries = self.young, self.young_entries
        self.young, self.young_entries = {}, {}
        self.work['frozen_objects'] = len(self.frozen)

    def collect(self, roots, forced):
        before, marked, directories = len(self.young), set(), set()
        stack = list(roots)
        steps, frozen_stops = 0, 0
        read_start = self.work['object_reads']
        field_start = self.work['selected_child_reads']
        while stack:
            hashed = stack.pop()
            steps += 1
            if hashed == self.p.nil or hashed in marked:
                continue
            if hashed in self.frozen:
                frozen_stops += 1
                continue
            obj = self.get(hashed)
            marked.add(hashed)
            stack.extend(self.children(obj, directories, stop_frozen=True))
        new_young, new_entries = {}, {}
        for hashed in marked:
            old = self.young[hashed]
            # New arena objects force coordinate references to be rebuilt;
            # immutable bytes and public/creation identifiers remain equal.
            obj = Object(old.uid, old.tag, old.body)
            new_young[hashed] = obj
            if obj.tag == b'entry':
                key = coordinate(entry(self.p, obj.body))
                assert key not in new_entries and key not in self.frozen_entries
                new_entries[key] = EntryLocation(hashed, obj)
                self.work['relocated_entry_objects'] += 1
        peak = len(self.frozen)+before+len(new_young)
        self.young, self.young_entries = new_young, new_entries
        self.work['maximum_two_arena_objects'] = max(self.work['maximum_two_arena_objects'], peak)
        kind = 'forced' if forced else 'automatic'
        self.work[kind+'_collections'] += 1
        self.work[kind+'_trace_steps'] += steps
        self.work[kind+'_reclaimed_objects'] += before-len(new_young)
        self.work[kind+'_frozen_stops'] += frozen_stops
        return {'before': before, 'after': len(new_young), 'reclaimed': before-len(new_young),
                'trace_steps': steps, 'object_reads': self.work['object_reads']-read_start,
                'selected_child_reads': self.work['selected_child_reads']-field_start,
                'peak_objects': peak, 'forced': forced}


class RecordingLedger(BASE_LEDGER):
    def __init__(self, p, store):
        super().__init__(p)
        self.store = store
        assert store.p is None or store.p is p
        store.p = p

    def hash(self, tag, body):
        hashed = super().hash(tag, body)
        self.store.add(tag, body, hashed)
        return hashed


@contextmanager
def recording(store):
    """Single-threaded diagnostic injection, restored even after failure."""
    old = packed.Ledger
    packed.Ledger = lambda p: RecordingLedger(p, store)
    try:
        yield
    finally:
        packed.Ledger = old


class Recent:
    """A monotone ordinal counter and only the newest payload; no dead slots."""
    def __init__(self, values):
        self.total = len(values)
        self.last = values[-1] if self.total else None

    def __len__(self):
        return self.total

    def append(self, value):
        self.total += 1
        self.last = value

    def __getitem__(self, ordinal):
        assert self.total and ordinal in (-1, self.total-1)
        return self.last


class LivePages:
    def __init__(self, pages):
        self.total, self.live = len(pages), dict(enumerate(pages))

    def __len__(self):
        return self.total

    def __getitem__(self, ordinal):
        return self.live[ordinal]

    def append(self, page):
        self.live[self.total] = page
        self.total += 1

    def prune(self, *ordinals):
        self.live = {i: self.live[i] for i in ordinals}


class StreamingIndex(radix.Index):
    def __init__(self, b, t, store):
        self.store = store
        with recording(store):
            super().__init__(b, t)
        self.root_refs = Recent(self.root_refs)

    def new_node(self, level, lo, inherited):
        with recording(self.store):
            return super().new_node(level, lo, inherited)

    def emit(self, node):
        super().emit(node)
        if not isinstance(self.headers, Recent):
            self.headers = Recent(self.headers)
        for part in (node.pending, node.directory):
            if not isinstance(part.checkpoints, Recent):
                part.checkpoints = Recent(part.checkpoints)
            if not isinstance(part.pages, LivePages):
                part.pages = LivePages(part.pages)
        node.pending.pages.prune(node.pending.base.page, node.pending.fresh.number)
        node.directory.pages.prune(node.directory.base.page, node.directory.fresh)
        self.store.work['changed_node_prunes'] += 1


class Retention:
    def __init__(self, writer, threshold):
        assert threshold > 0 and not threshold & (threshold-1)
        self.writer, self.store, self.threshold = writer, writer.store, threshold
        self.anchors, self.accepted = {}, []
        self.anchor_nodes = 0
        self.frozen = False
        self.last_allocations = self.previous_envelope = 0
        self.collections = []
        self.install(writer.checkpoints[-1], True)

    def install(self, checkpoint, accepted):
        if not accepted:
            return
        root, cp = checkpoint
        self.accepted.append((root, cp))
        if cp.assignments < self.threshold:
            return
        band = cp.assignments.bit_length()-1
        old = self.anchors.get(band)
        if old is not None:
            assert old[0][1].assignments <= cp.assignments
            self.anchor_nodes -= old[1]
        count = len(self.writer.nodes)
        self.anchors[band] = (checkpoint, count)
        self.anchor_nodes += count

    def choose(self, checkpoint):
        cp = checkpoint[1]
        if cp.assignments < self.threshold:
            return checkpoint
        chosen = self.anchors[cp.assignments.bit_length()-1][0]
        assert cp.assignments <= chosen[1].assignments < 2*cp.assignments
        return chosen

    def envelope(self):
        bound = (48*self.writer.p.b+8)*(len(self.writer.nodes)+self.anchor_nodes)
        assert bound >= self.previous_envelope
        self.previous_envelope = bound
        return bound

    def roots(self):
        return [self.writer.root.ref.root]+[pair[0][1].root.root for pair in self.anchors.values()]

    def boundary(self, assignment_allocations=0, force=False):
        if self.writer.rows < self.threshold:
            assert not self.frozen
            return None
        if not self.frozen:
            assert self.writer.rows == self.threshold
            self.store.freeze()
            self.frozen = True
            self.last_allocations = self.store.work['allocated_objects']
        bound = self.envelope()
        if len(self.store.young) <= 2*bound and not force:
            return None
        new_allocations = self.store.work['allocated_objects']-self.last_allocations
        if not force:
            assert new_allocations > bound
            assert len(self.store.young) <= 2*bound+assignment_allocations
        result = self.store.collect(self.roots(), force)
        assert result['after'] <= bound
        assert result['trace_steps'] <= 8*bound
        assert result['object_reads']+result['selected_child_reads'] <= 8*bound
        assert result['peak_objects'] <= len(self.store.frozen)+3*bound+assignment_allocations
        result.update(envelope=bound, new_allocations=new_allocations, rows=self.writer.rows)
        self.collections.append(result)
        self.last_allocations = self.store.work['allocated_objects']
        return result


class Archive:
    def __init__(self, store, spans):
        self.store, self.p, self.spans = store, store.p, tuple(spans)

    def position(self, root, prefix, ordinal):
        p, rank, lists, trees = self.p, prefix-1-ordinal, [], []
        assert 0 <= ordinal < prefix
        while True:
            obj = self.store.get(root, b'list')
            lists.append(obj.body)
            r = Reader(p, obj.body)
            size, tree, tail = r.word(), r.digest(), r.digest()
            r.done()
            if rank < size:
                break
            rank, root = rank-size, tail
        while True:
            obj = self.store.get(tree, b'leaf' if size == 1 else b'node')
            trees.append(obj.body)
            if rank == 0:
                return packed.Position(tuple(lists), tuple(trees))
            assert size > 1
            size = (size-1)//2
            if rank <= size:
                rank, tree = rank-1, obj.body[p.digest_bytes:2*p.digest_bytes]
            else:
                rank, tree = rank-size-1, obj.body[2*p.digest_bytes:]

    def short_field(self, header, rank):
        p, slot = self.p, header.slot(self.p, rank)
        code, ordinal = header.selected(p, slot)
        desc = header.pages[code]
        group = ordinal//p.t
        length = p.t if group < desc.full else desc.tail_length
        hashed, chunk = self.store.entry_at(('short', desc.owner, desc.page, group, length))
        assert group <= desc.full
        if group == desc.full:
            assert hashed == desc.tail_hash
        return chunk.fields[ordinal % p.t], chunk, desc, group

    def short_probe(self, header, rank):
        p, slot = self.p, header.slot(self.p, rank)
        code, ordinal = header.selected(p, slot)
        desc = header.pages[code]
        group = ordinal//p.t
        assert group <= desc.full
        length = p.t if group < desc.full else desc.tail_length
        field = self.store.short_field_at(
            ('short', desc.owner, desc.page, group, length), ordinal % p.t)
        assert field.slot == slot
        return field

    def short_query(self, root, key):
        h = short_header(self.p, self.store.get(root, b'header').body)
        lo, hi = 0, h.count
        while lo < hi:
            mid = (lo+hi)//2
            if self.short_probe(h, mid).key < key:
                lo = mid+1
            else:
                hi = mid
        if lo < h.count and self.short_probe(h, lo).key == key:
            ranks = [lo]
        else:
            ranks = [x for x in (lo-1, lo) if 0 <= x < h.count]
        openings = []
        for rank in ranks:
            field, chunk, desc, group = self.short_field(h, rank)
            path = self.position(desc.root, desc.full, group) if group < desc.full else None
            openings.append(packed.Opening(rank, chunk, path))
        return packed.Query(h, tuple(openings))

    def long_opening(self, root, slot):
        h = long_header(self.p, self.store.get(root, b'long-directory-v1').body)
        if not h.present & (1 << slot):
            return radix.DirectoryOpening(h, None, None)
        code, ordinal = h.selected(self.p, slot)
        desc = h.pages[code]
        _, field = self.store.entry_at(('long', desc.owner, desc.page, ordinal))
        assert field.slot == slot and ordinal < desc.prefix
        return radix.DirectoryOpening(h, field, self.position(desc.root, desc.prefix, ordinal))

    def prove(self, cp, slot):
        if slot >= cp.distinct:
            return radix.Proof(cp, ())
        ref, steps = cp.root, []
        while True:
            h = node_header(self.p, self.store.get(ref.root, b'selective-radix-node-v1').body)
            assert (h.owner, h.hid) == (ref.owner, ref.hid)
            local = self.short_query(h.pending_root, slot)
            if len(local.openings) == 1:
                field = self.short_field(local.header, local.openings[0].rank)[0]
                if field.key == slot:
                    steps.append(radix.Step(h, local, None))
                    return radix.Proof(cp, tuple(steps))
            assert h.level > 0
            digit = (slot-h.lo) >> self.p.radix_shifts[h.level-1]
            opening = self.long_opening(h.directory_root, digit)
            steps.append(radix.Step(h, local, opening))
            ref = opening.field.child
            assert ref is not None


def fixture(b, t, seed, count=256):
    rng, counts = random.Random(seed), Counter()
    store = Store()
    writer, reference = StreamingIndex(b, t, store), radix.Index(b, t)
    slots = []
    for i in range(count):
        slot = writer.distinct if i < 48 or i % 11 == 0 else rng.randrange(writer.distinct)
        slots.append(slot)
        writer.assign(slot)
        reference.assign(slot)
        assert writer.root.ref == reference.root.ref
        assert len(writer.headers) == len(reference.headers)
        counts['assignment_root_equalities'] += 1
        if i % 7 == 0 or i+1 == count:
            assert writer.publish() == reference.publish()
            assert writer.checkpoints[-1] == reference.checkpoints[-1]
            counts['checkpoint_equalities'] += 1
    assert writer.online_hashes() == reference.online_hashes()
    assert store.next_uid <= writer.online_hashes()
    assert store.work['maximum_body_bytes'] <= 8*writer.p.digest_bytes
    for node in writer.nodes:
        assert len(node.pending.pages.live) == len(node.directory.pages.live) == 2
        assert isinstance(node.pending.checkpoints, Recent)
        assert isinstance(node.directory.checkpoints, Recent)
    checkpoints = tuple(writer.checkpoints)
    archive = Archive(store.detached(), writer.spans)
    expected_archive = reference.detach()
    emitted = writer.online_hashes()
    del writer, reference, store
    counts['producer_histories_discarded'] += 1
    for number, (root, cp) in enumerate(checkpoints):
        image = {slot: row for row, slot in enumerate(slots[:cp.assignments])}
        keys = set(range(min(cp.distinct+2, 10))) | {cp.distinct, cp.distinct+1}
        keys.update(rng.randrange(cp.distinct) for _ in range(6) if cp.distinct)
        for key in sorted(keys):
            proof = archive.prove(cp, key)
            assert proof == expected_archive.prove(number, key)
            assert radix.verify(archive.p, archive.spans, root, key, proof) == (True, image.get(key))
            counts['detached_proof_equalities'] += 1
            radix.tamper_checks(archive.p, archive.spans, root, key, proof, counts)
    return {'b': b, 't': t, 'seed': seed, 'assignments': count,
            'emitted_hashes': emitted, 'stored_objects': archive.store.next_uid,
            'counts': dict(counts)}


def retained_fixture(b, t, seed, count, threshold):
    rng, counts = random.Random(seed), Counter()
    store = Store()
    writer, reference = StreamingIndex(b, t, store), radix.Index(b, t)
    policy = Retention(writer, threshold)
    slots = []

    def publish(accepted):
        old_anchors = dict(policy.anchors)
        assert writer.publish() == reference.publish()
        assert writer.checkpoints[-1] == reference.checkpoints[-1]
        policy.install(writer.checkpoints[-1], accepted)
        if not accepted:
            assert old_anchors == policy.anchors
            counts['failed_publications_preserve_anchors'] += 1
        else:
            counts['accepted_publications'] += 1

    for i in range(count):
        slot = writer.distinct if i < 48 else rng.randrange(writer.distinct)
        slots.append(slot)
        before = store.work['allocated_objects']
        writer.assign(slot)
        reference.assign(slot)
        assert writer.root.ref == reference.root.ref
        counts['assignment_root_equalities'] += 1
        if writer.rows == threshold:
            store.audit_creation_order()
            counts['frozen_creation_order_audits'] += 1
        collected = policy.boundary(store.work['allocated_objects']-before)
        if i+1 in (1, 3, 9, 13, 257, count) or (i > 300 and i % 37 == 0):
            publish(True)
            if i+1 in (13, count):
                publish(True)
                counts['repeated_publications'] += 1
        if i % 41 == 0:
            publish(False)
        if collected is not None:
            # Check immediately after actual reclamation, before more writes.
            counts['coordinate_reference_checks'] += store.audit_coordinate_objects()
            archive = Archive(store, writer.spans)
            for original in policy.accepted:
                root, cp = policy.choose(original)
                key = rng.randrange(cp.distinct) if cp.distinct else 0
                expected = {k: row for row, k in enumerate(slots[:cp.assignments])}.get(key)
                proof = archive.prove(cp, key)
                assert radix.verify(writer.p, writer.spans, root, key, proof) == (True, expected)
                counts['immediate_post_collection_queries'] += 1

    stopped_young = len(store.young)
    if policy.frozen:
        assert stopped_young <= 2*policy.envelope()
        counts['stopped_input_within_envelope'] += 1
        policy.boundary(force=True)
    assert writer.online_hashes() == reference.online_hashes()
    assert store.next_uid <= writer.online_hashes()
    assert all(len(n.pending.pages.live) == len(n.directory.pages.live) == 2 for n in writer.nodes)
    live = {**store.frozen, **store.young}
    for obj in live.values():
        if obj.tag == b'entry' and obj.body.startswith(LONG):
            field = entry(writer.p, obj.body)
            if field.child is not None and field.child.root not in live:
                counts['retained_stale_payloads_with_reclaimed_child'] += 1
    counts['frozen_partial_tails'] = sum(obj.tag == b'entry' and not obj.body.startswith(LONG)
        and len(entry(writer.p, obj.body).fields) < t for obj in store.frozen.values())
    originals = tuple(policy.accepted)
    choices = tuple(policy.choose(cp) for cp in originals)
    # Validate root selection across empty dyadic bins and arbitrarily long gaps.
    for old, new in zip(originals, choices):
        assert new[1].assignments == old[1].assignments or (
            old[1].assignments >= threshold and old[1].assignments < new[1].assignments < 2*old[1].assignments)
    source = reference.detach()
    archive = Archive(store.detached(), writer.spans)
    metrics = dict(store.work)
    collections = list(policy.collections)
    live_count, entry_count = len(live), len(store.frozen_entries)+len(store.young_entries)
    assert store.audit_coordinate_objects() == entry_count
    assert archive.store.audit_coordinate_objects() == entry_count
    counts['coordinate_reference_checks'] += 2*entry_count
    monotone_highwater = store.next_uid
    frozen_count = len(store.frozen)
    node_count = len(writer.nodes)
    del writer, reference, store, policy, live
    counts['producer_and_policy_discarded'] += 1
    for original, selected in zip(originals, choices):
        root, cp = selected
        image = {key: row for row, key in enumerate(slots[:cp.assignments])}
        old_image = {key: row for row, key in enumerate(slots[:original[1].assignments])}
        keys = {0, cp.distinct, cp.distinct+1}
        keys.update(rng.randrange(cp.distinct) for _ in range(8) if cp.distinct)
        for key in sorted(keys):
            proof = archive.prove(cp, key)
            assert proof == source.prove(cp.publication, key)
            assert radix.verify(archive.p, archive.spans, root, key, proof) == (True, image.get(key))
            name = 'early_original_root_queries' if original[1].assignments < threshold else 'selected_anchor_queries'
            counts[name] += 1
            if image.get(key) != old_image.get(key):
                counts['later_answer_is_not_original_answer'] += 1
            radix.tamper_checks(archive.p, archive.spans, root, key, proof, counts)
    for _, cp in originals:
        if cp.root.root not in archive.store.frozen and cp.root.root not in archive.store.young:
            try:
                archive.prove(cp, 0)
            except KeyError:
                counts['discarded_physical_root_unavailable'] += 1
            else:
                raise AssertionError('discarded root unexpectedly readable')
    assert entry_count <= live_count
    if count >= threshold:
        assert frozen_count > 0
        if t > 1:
            assert counts['frozen_partial_tails'] > 0
    return {'b': b, 't': t, 'seed': seed, 'assignments': count, 'threshold': threshold,
            'current_logical_nodes': node_count, 'monotone_allocation_highwater': monotone_highwater,
            'retained_objects': live_count, 'retained_entry_coordinates': entry_count,
            'frozen_objects': frozen_count, 'young_objects_before_final_forced_collection': stopped_young,
            'largest_accepted_publication_jump': max((b[1].assignments-a[1].assignments
                for a, b in zip(originals, originals[1:])), default=0), 'collections': collections,
            'work': metrics, 'counts': dict(counts)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    fixtures = [fixture(b, t, 700+b*10+t) for b, t in ((2, 1), (2, 2), (4, 1), (4, 2), (4, 4), (8, 1))]
    total = Counter()
    for case in fixtures:
        total.update(case['counts'])
    retained = [retained_fixture(b, t, seed, count, threshold) for b, t, seed, count, threshold in (
        (2, 1, 811, 1024, 8), (2, 2, 812, 1536, 16),
        (4, 1, 821, 1536, 8), (4, 2, 822, 1536, 16),
        (8, 1, 831, 2048, 8), (4, 4, 823, 80, 128))]
    retention_total = Counter()
    for case in retained:
        retention_total.update(case['counts'])
    assert sum(c['work'].get('automatic_collections', 0) for c in retained) > 0
    assert retention_total['retained_stale_payloads_with_reclaimed_child'] > 0
    assert retention_total['discarded_physical_root_unavailable'] > 0
    assert retention_total['later_answer_is_not_original_answer'] > 0
    sources = [Path(__file__), Path(radix.__file__), Path(packed.__file__)]
    report = {'fixtures': fixtures, 'counts': dict(total), 'retention_fixtures': retained,
              'retention_counts': dict(retention_total),
              'dependencies': {str(p.resolve().relative_to(Path.cwd())):
                  hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
              'collector_implemented': True, 'selective_raw_integration': False,
              'claims_timing': False, 'claims_concrete_security': False,
              'claims_fast_local_predecessor': False}
    data = json.dumps(report, indent=2)+'\n'
    if args.output:
        args.output.write_text(data)
    print(data)


if __name__ == '__main__':
    main()
