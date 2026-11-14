"""Detached all-boundary reconstruction, predecessor chains and archive counts."""

from copy import deepcopy
from dataclasses import replace
from itertools import product
import json

from .batch_openings import tree_read
from .compose_batches import Transition
from .counted_history import build_tree, key_for
from .semantic_batches import Producer, verify_batch
from .shared_witness_archive import CompleteChronicle, WitnessArchive


def reject(call):
    try:
        call()
    except ValueError:
        return
    raise AssertionError('invalid historical witness accepted')


def verify(t):
    return verify_batch(t.old, t.new, t.records, t.packet)


def size_check(archive):
    r = len(archive.rows.values)
    assert len(archive.updates) == r - 1
    assert len(archive.net_bodies) <= r + archive.forwards + archive.wrappers
    assert len(archive.parents) == archive.boundaries[-1].net.slots
    for tree in (archive.raw, archive.rows):
        n = len(tree.values)
        assert sum(map(len, tree.levels)) == 2 * n - n.bit_count()
        assert all(len(level) == n >> h for h, level in enumerate(tree.levels))
    for update in archive.updates:
        for item in update.proof:
            if item.body is not None:
                assert item is archive.net_bodies[item.body.root()]
    assert set(vars(archive)) == {'boundaries', 'raw', 'rows', 'parents', 'updates',
                                  'net_bodies', 'forwards', 'wrappers'}


def make(blocks, budget):
    producer = Producer(width=16, budget=budget)
    archive = WitnessArchive(producer.checkpoint)
    for block in blocks:
        records = tuple(block)
        old, new, packet = producer.batch(records)
        archive.ingest(Transition(old, new, records, packet))
        size_check(archive)
    expected = tuple(producer.source.rows)
    del producer, old, new, packet
    return archive, expected


def exercise(blocks, budget, counts):
    archive, expected = make(blocks, budget)
    counts['fixtures'] += 1
    counts['retained_bodies'] += len(archive.net_bodies)
    counts['stored_updates'] += len(archive.updates)
    for end in range(len(archive.boundaries)):
        for start in range(end + 1):
            t, stats = archive.interval(start, end)
            rows, _ = verify(t)
            assert rows == expected[t.old.net.cut:t.new.net.cut]
            assert stats['ancestor_steps'] == t.new.net.slots - t.old.net.slots
            assert stats['ancestor_steps'] <= len(rows)
            counts['intervals'] += 1
            counts['verified_rows'] += len(rows)
            counts['ancestor_steps'] += stats['ancestor_steps']
            if t.records:
                reject(lambda: verify(replace(t, records=(t.records[0] + b'\x00',) + t.records[1:])))
                reject(lambda: verify(replace(t, packet=replace(t.packet, updates=t.packet.updates[:-1]))))
                reject(lambda: verify(replace(t, old=replace(t.old, row_root='0' * 64))))
                counts['packet_rejections'] += 3
    before = deepcopy(archive)
    tip = archive.boundaries[-1]
    invalid = Transition(tip, tip, (b'new|invalid',), archive.interval(0, 0)[0].packet)
    reject(lambda: archive.ingest(invalid))
    assert archive.boundaries == before.boundaries
    assert archive.net_bodies == before.net_bodies and archive.updates == before.updates
    assert archive.raw.values == before.raw.values and archive.rows.values == before.rows.values
    assert archive.parents == before.parents
    assert archive.raw.levels == before.raw.levels and archive.rows.levels == before.rows.levels
    assert (archive.forwards, archive.wrappers) == (before.forwards, before.wrappers)
    counts['ingestion_rejections'] += 1
    # A body required at the public left endpoint cannot be replaced by its
    # absence, even when all old checkpoint metadata and source bytes remain.
    if archive.boundaries[-1].raw_count:
        broken = deepcopy(archive)
        del broken.net_bodies[broken.boundaries[0].net.root]
        reject(lambda: broken.interval(0, len(broken.boundaries) - 1))
        counts['missing_body_rejections'] += 1
    return archive


def main():
    counts = dict(fixtures=0, intervals=0, verified_rows=0, ancestor_steps=0,
                  retained_bodies=0, stored_updates=0, packet_rejections=0,
                  ingestion_rejections=0, missing_body_rejections=0,
                  chronicle_proofs=0, wrong_gap_rejections=0)
    alphabet = (b'', b'a|one', b'b|two', b'a,b,a|both')
    for raw in product(alphabet, repeat=3):
        exercise(((), (raw[0],), (), raw[1:], ()), 64, counts)
    for budget in (64, 128, 512):
        records = tuple(str(i).encode() + b',a|' + bytes([i]) for i in range(22))
        wide = b','.join(str(i).encode() for i in range(45)) + b'|wide'
        exercise(((wide,), (), records[:7], records[7:16], (), records[16:],
                  (b'', b'a|again'), ()), budget, counts)
    labels = sorted((str(i).encode() for i in range(48)), key=key_for)
    blocks = tuple((label + b'|ascending',) for label in labels)
    # Sparse checkpoints avoid a quadratic number of expensive fixture checks;
    # the parent chain itself remains length 48 and is exercised as one range.
    archive, expected = make((sum(blocks[:3], ()), sum(blocks[3:], ())), 64)
    t, stats = archive.interval(1, 2)
    assert verify(t)[0] == expected[t.old.net.cut:t.new.net.cut]
    assert stats['ancestor_steps'] == 45
    assert sum(archive.parents[s] == s - 1 for s in range(2, len(archive.parents))) == 48
    broken = deepcopy(archive)
    broken.parents[t.old.net.slots] = 1  # Marker is below a genuine old application key.
    bad, _ = broken.interval(1, 2)
    reject(lambda: verify(bad))
    counts['wrong_gap_rejections'] += 1
    counts['chain_new_slots'] = stats['ancestor_steps']
    counts['chain_naive_parent_steps'] = sum(range(1, stats['ancestor_steps'] + 1))
    # Independent rebuilt trees check every old fringe, not only published cuts.
    tree = CompleteChronicle('independent-fringe-check', 'row')
    for i in range(65):
        tree.append(('value', i))
    for n in range(1, 66):
        expected_root = build_tree(tree.context, tree.domain, tree.values[:n]).root
        assert tree.root(n) == expected_root
        for indices in ((0,), (n - 1,), tuple(range(0, n, 3))):
            proof = tree.opening(n, indices)
            values, _ = tree_read(tree.context, tree.domain, expected_root, n, indices, proof)
            assert values == tuple(tree.values[i] for i in indices)
            counts['chronicle_proofs'] += 1
    assert counts['wrong_gap_rejections'] > 0 and counts['intervals'] > 1000
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
