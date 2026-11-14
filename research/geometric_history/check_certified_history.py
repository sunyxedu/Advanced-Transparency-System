"""Detached, complete historical queries with real linear-witness verification."""

from contextlib import ExitStack
from dataclasses import replace
import gc
import json
from unittest.mock import patch
import weakref

from . import semantic_batches, replayed_witness_source
from .certified_history import (Anchors, PrivateIndex, Query, chronicle_bridge,
                                history_from_anchor, make_query, verify_query)
from .certified_mass import verify_cover
from .check_certified_mass import Harness
from .check_streamed_primitives import rejected
from .counted_history import build_tree, key_for, labels_for, prefix_bridge, verify_prefix
from .semantic_batches import Producer
from .shared_witness_archive import CompleteChronicle, WitnessArchive


class BoundedPostings:
    def __init__(self, values, limit):
        self.values, self.limit, self.reads = values, limit, 0

    def __len__(self):
        return len(self.values)

    def __getitem__(self, index):
        assert type(index) is int and 0 <= index < self.limit, 'read outside anchor postings'
        self.reads += 1
        return self.values[index]


def avl_audit(root):
    if root is None:
        return [], 0, set()
    left, a, left_ids = avl_audit(root.left)
    right, b, right_ids = avl_audit(root.right)
    assert abs(a - b) <= 1 and root.height == 1 + max(a, b)
    assert (not left or left[-1][0] < root.key) and (not right or root.key < right[0][0])
    return left + [(root.key, root.slot)] + right, root.height, left_ids | right_ids | {id(root)}


def check_bridges(counts):
    chronicle = CompleteChronicle('certified-history-bridges', 'raw')
    original = CompleteChronicle.subtree
    calls = 0

    def counted(self, start, size):
        nonlocal calls
        calls += 1
        return original(self, start, size)

    for size in range(66):
        if size:
            chronicle.append(str(size))
        tree = build_tree(chronicle.context, chronicle.domain, chronicle.values)
        for cut in range(size + 1):
            calls = 0
            with patch.object(CompleteChronicle, 'subtree', counted):
                proof = chronicle_bridge(chronicle, cut, size)
            assert proof == prefix_bridge(tree, cut)
            assert calls <= 3 * max(1, size.bit_length())
            verify_prefix(chronicle.context, chronicle.domain, cut, chronicle.root(cut),
                          size, tree.root, proof)
            counts['chronicle_bridges'] += 1


def exercise(budget, counts):
    h = Harness(budget)
    index = PrivateIndex()
    anchors = Anchors(h.arena, h.archive, h.producer.net.checkpoint, index.root)
    producer_ref, source_ref = weakref.ref(h.producer), weakref.ref(h.producer.source)
    handles = [h.producer.net.checkpoint.handle]
    raw = []
    wide = b','.join(str(i).encode() for i in range(21)) + b'|wide'
    blocks = [(), (b'',), (b'a|one',), (b'|none',), (b'a,b,a|two',), (),
              (b'f|' + b'x' * 513,), (wide,), (b'b|b', b'a|a')]
    blocks += [(str(i % 4).encode() + b',a|step',) for i in range(12)]
    blocks += [(), (b'future|last',), ()]
    for records in blocks:
        h.advance(records)
        raw.extend(records)
        index.extend(h.last_rows)
        publication = len(h.archive.states) - 1
        counts['rejected'] += rejected(lambda: anchors.install(publication + 1,
                                                              h.producer.net.checkpoint, index.root))
        anchors.install(publication, h.producer.net.checkpoint, index.root)
        handles.append(h.producer.net.checkpoint.handle)
        key_union, whole_sizes = set(), 0
        for anchor in anchors.bands.values():
            keys, _, ids = avl_audit(anchor.keys)
            assert len(keys) == anchor.state.checkpoint.net.slots
            key_union |= ids
            whole_sizes += len(keys)
        assert len(key_union) <= whole_sizes <= 4 * h.archive.states[-1].mass
        counts['anchor_union_checks'] += 1
    # No original producer or old native-root catalogue participates in queries.
    for name in tuple(h.arena.roots):
        if not name.startswith(anchors.name + '/'):
            h.arena.root(name, None)
    h.frontier.frames.clear()
    del h.producer
    gc.collect()
    assert producer_ref() is source_ref() is None
    h.arena.collect(h.arena.potential())
    h.arena.audit()
    deleted = sum(handle not in h.arena.objects for handle in set(handles))
    assert deleted > 0
    counts['discarded_original_roots'] += deleted
    assert set(vars(h.data)) == {'raw', 'rows', 'parents', 'boundaries'}
    assert set(vars(h.archive)) == {'states', 'nodes', 'heads'}

    def forbidden(*args, **kwargs):
        raise AssertionError('query consulted an original producer or old witness reconstruction')

    genesis = h.archive.states[0]
    keys = [key_for(x) for x in (b'a', b'b', b'f', b'3', b'future', b'absent')]
    samples = {}
    all_postings = index.postings
    with ExitStack() as stack:
        for owner, name in ((Producer, 'batch'), (Producer, 'refresh'),
                            (semantic_batches, 'history'), (WitnessArchive, 'interval'),
                            (replayed_witness_source, 'open_source')):
            stack.enter_context(patch.object(owner, name, forbidden))
        for publication, old in enumerate(h.archive.states):
            anchor = anchors.select(old)
            index.postings = {key: BoundedPostings(values, sum(row.position < anchor.net.cut
                                                             for row in values))
                              for key, values in all_postings.items()}
            n = old.checkpoint.raw_count
            ranges = sorted({(0, n), (0, 0), (n, n), (n // 2, n)})
            for key in keys:
                for start, stop in ranges:
                    readings = sum(x.reads for x in index.postings.values())
                    packet = make_query(anchors, h.data, index, publication, key, start, stop)
                    before = h.checks
                    answer, pieces = verify_query(genesis, old.pin(), key, start, stop, packet, h.check)
                    expected = tuple((i, raw[i]) for i in range(start, stop)
                                     if key in {key_for(x) for x in labels_for(raw[i])})
                    assert tuple((x.raw, x.payload) for x in answer) == expected
                    assert h.checks - before == pieces
                    guard = index.postings.get(key)
                    used = sum(x.reads for x in index.postings.values()) - readings
                    assert used <= 2 * ((guard.limit if guard else 0) + 1).bit_length() + 3 * len(answer) + 3
                    assert pieces <= 2 * old.mass.bit_length()
                    counts['historical_queries'] += 1
                    counts['returned_records'] += len(answer)
                    if old == packet.anchor:
                        counts['equal_state_queries'] += 1
                        if n:
                            assert pieces > 0 and packet.anchor_cover is None
                            samples.setdefault('same', (key, start, stop, packet))
                    else:
                        counts['later_anchor_queries'] += 1
                        samples.setdefault('later', (key, start, stop, packet))
                    if answer:
                        samples.setdefault('output', (key, start, stop, packet))
            index.postings = all_postings

    key, start, stop, packet = samples['same']

    def bad(changed, pin=None):
        counts['rejected'] += rejected(lambda: verify_query(genesis, pin or packet.old.pin(),
                                                           key, start, stop, changed, h.check))

    bad(replace(packet, old_cover=()))
    bad(packet, '0' * 64)
    bad(replace(packet, raw_bridge=()))
    bad(replace(packet, row_bridge=()))
    bad(replace(packet, old_cover=(replace(packet.old_cover[0], evidence=None),)
                                 + packet.old_cover[1:]))
    key, start, stop, packet = samples['later']
    bad(replace(packet, anchor_cover=None))
    wrong_mass = replace(packet.anchor, raw_bytes=packet.anchor.raw_bytes + 1)
    cover = packet.anchor_cover[:-1] + (replace(packet.anchor_cover[-1], new=wrong_mass),)
    bad(replace(packet, anchor=wrong_mass, anchor_cover=cover))
    key, start, stop, packet = samples['output']
    modified = replace(packet.history.returned[0], payload=packet.history.returned[0].payload + b'!')
    bad(replace(packet, history=replace(packet.history, returned=(modified,) + packet.history.returned[1:])))
    bad(replace(packet, history=replace(packet.history, returned=packet.history.returned[1:])))

    # Every certificate is valid on this fork. Its raw-prefix bridge must still
    # fail against the client's original pinned branch, despite a valid index.
    original_at = 3  # empty publication, empty raw record, then a|one
    old = h.archive.states[original_at]
    fork = Harness(budget)
    fork_index = PrivateIndex()
    fork_anchors = Anchors(fork.arena, fork.archive, fork.producer.net.checkpoint, fork_index.root)
    for records in ((b'',), (b'b|one',), (b'',)):
        fork.advance(records)
        fork_index.extend(fork.last_rows)
        fork_anchors.install(len(fork.archive.states) - 1, fork.producer.net.checkpoint, fork_index.root)
    anchor = fork_anchors.select(old)
    assert old.mass.bit_length() == anchor.state.mass.bit_length()
    fork_cover = fork.archive.cover(anchor.publication)
    assert verify_cover(genesis, anchor.state, fork_cover, fork.check)
    key, start, stop = key_for(b'a'), 0, old.checkpoint.raw_count
    forged = Query(old, anchor.state, h.archive.cover(original_at), fork_cover,
                   chronicle_bridge(fork.data.raw, old.checkpoint.raw_count, anchor.state.checkpoint.raw_count),
                   chronicle_bridge(fork.data.rows, old.checkpoint.net.cut, anchor.state.checkpoint.net.cut),
                   history_from_anchor(fork.arena, fork.data, fork_index, anchor, key, start, stop))
    try:
        verify_query(genesis, old.pin(), key, start, stop, forged, h.check)
    except ValueError as error:
        assert str(error) == 'old prefix root'
        counts['valid_fork_rejections'] += 1
    else:
        raise AssertionError('valid different fork accepted as an original prefix')
    counts['certificate_checks'] += h.checks + fork.checks
    counts['full_witness_bytes_read'] += h.read_bytes + fork.read_bytes
    counts['full_witness_rows_read'] += h.read_rows + fork.read_rows


def main():
    counts = dict(chronicle_bridges=0, anchor_union_checks=0, discarded_original_roots=0,
                  historical_queries=0, equal_state_queries=0, later_anchor_queries=0,
                  returned_records=0, certificate_checks=0, full_witness_bytes_read=0,
                  full_witness_rows_read=0, valid_fork_rejections=0, rejected=0)
    check_bridges(counts)
    for budget in (64, 512):
        exercise(budget, counts)
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
