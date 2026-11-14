"""Real weighted root retention, replayed complete semantics and exact sums."""

from contextlib import ExitStack
from dataclasses import replace
from fractions import Fraction
from itertools import product
import json
from types import SimpleNamespace
from unittest.mock import patch
import weakref

from . import semantic_batches, sorted_semantic_rows
from .buffered_transition import Producer as NetProducer
from .check_streamed_primitives import OnePass, rejected
from .replayed_witness_source import open_source
from .semantic_batches import Producer, verify_batch
from .shared_witness_archive import CompleteChronicle, WitnessArchive
from .snapshot_frontier import SnapshotFrontier, capped_buffer
from .snapshot_replay import path_union_bound
from .streamed_semantic_rows import Packet, verify


def append_data(data, new, records, rows):
    for index, row in enumerate(rows):
        if row.kind == 'event' and row.slot == len(data.parents):
            repair = rows[index + 1]
            assert repair.kind == 'repair' and repair.successor == row.key
            data.parents.append(repair.slot)
        data.rows.append(row)
    for raw in records:
        data.raw.append(raw.hex())
    data.boundaries.append(new)
    assert data.rows.root(new.net.cut) == new.row_root
    assert data.raw.root(new.raw_count) == new.raw_root
    assert set(vars(data)) == {'raw', 'rows', 'parents', 'boundaries'}


def snapshot_bound(arena, checkpoints, mass, counts):
    if not checkpoints:
        return
    roots = [cp.handle for cp in checkpoints]
    union = arena.reachable(roots)
    first = arena.reachable(roots[:1])
    cap = checkpoints[-1].capacity
    bound = len(first)
    for old, new in zip(checkpoints, checkpoints[1:]):
        difference = arena.reachable([new.handle]) - arena.reachable([old.handle])
        allowance = path_union_bound(cap, new.cut - old.cut)
        assert len(difference) <= allowance
        bound += allowance
        counts['endpoint_difference_checks'] += 1
    assert len(union) <= bound and len(union) <= 128 * (mass + 1)
    counts['snapshot_union_checks'] += 1


def checked_source(data, first, last, arena, start, counts):
    def forbidden(*args, **kwargs):
        raise AssertionError('snapshot source consulted an original producer or whole verifier')

    with ExitStack() as stack:
        for owner, name in ((Producer, 'batch'), (NetProducer, 'step'),
                            (WitnessArchive, 'interval'), (sorted_semantic_rows, 'verify'),
                            (sorted_semantic_rows, 'verify_batch'), (semantic_batches, 'verify_batch')):
            stack.enter_context(patch.object(owner, name, forbidden))
        source = open_source(data, first, last, arena, start)
        assert source.updates.replay is None
        stream = source.streams
        packet = replace(stream.packet, **{name: OnePass(getattr(stream.packet, name))
                         for name in ('old_net', 'old_rows', 'rows', 'updates', 'controls')})
        try:
            rows, work = verify(stream.old, stream.new, OnePass(stream.records), packet)
            assert rows == tuple(data.rows.values[p] for p in range(stream.old.net.cut, stream.new.net.cut))
            assert source.updates.generated == len(rows)
            assert source.updates.positions == work['updates'] + work['forwards']
            assert source.updates.closed
            counts['complete_replays'] += 1
            counts['replayed_rows'] += len(rows)
            counts['old_tree_opening_positions'] += source.old_opening_positions
        finally:
            source.close()
        arena.audit()


def exercise(budget, counts):
    producer = Producer(width=16, budget=budget)
    reference = weakref.ref(producer)
    arena = producer.net.arena
    data = SimpleNamespace(raw=CompleteChronicle(producer.source.context, 'raw'),
                           rows=CompleteChronicle(producer.source.context, 'row'),
                           parents=[None], boundaries=[producer.checkpoint])
    data.rows.append(producer.source.rows[0])
    policy = SnapshotFrontier(arena)
    wide = b','.join(str(i).encode() for i in range(40)) + b'|wide'
    blocks = [(), (b'a|one',), (b'|zero',), (b'a,b,c|many',), (b'a|' + b'x' * 257,), ()]
    blocks += [(str(i % 7).encode() + b',a|x',) for i in range(31)]
    blocks += [(wide,), (b'a,a|repeat', b'|zero'), (), (b'a,b|' + b'y' * 2048,), (wide,)]
    for records in blocks:
        policy.begin(producer.net.checkpoint)
        old, new, packet = producer.batch(records)
        rows, _ = verify_batch(old, new, tuple(records), packet)
        append_data(data, new, records, rows)
        weight = len(rows) + sum(map(len, records))
        del packet
        frame = policy.plan(producer.net.checkpoint, weight)
        mass = policy.mass + weight
        pending_roots = [x.start for x in policy.frames] + [policy.held, producer.net.checkpoint]
        snapshot_bound(arena, pending_roots, mass, counts)
        if frame is not None:
            # Full ordinary verification is a DIAGNOSTIC completion event.
            # No succinct certificate implementation is substituted for it.
            for _ in range(2):
                checked_source(data, frame.first, frame.last, arena, frame.start, counts)
            consumed = policy.pending[0]
            for child in policy.frames[len(policy.frames)-consumed:]:
                assert 2 * frame.mass > 3 * child.mass
        else:
            assert verify(old, new, iter(()), Packet())[0] == ()
        policy.finish(weight)
        assert sum(x.mass for x in policy.frames) == policy.mass == mass
        assert all(a.mass.bit_length() > b.mass.bit_length() for a, b in zip(policy.frames, policy.frames[1:]))
        snapshot_bound(arena, [x.start for x in policy.frames] + [producer.net.checkpoint], mass, counts)
        arena.audit()
        assert len(arena.objects) <= 1024 * (mass + 1)
        counts['publications'] += 1
    arena.root('detached-tip', producer.net.checkpoint.handle)
    for name in ('current', 'committed', 'old'):
        arena.root(name, None)
    del producer
    assert reference() is None
    arena.collect(arena.potential())
    for frame in policy.frames:
        checked_source(data, frame.first, frame.last, arena, frame.start, counts)
        counts['detached_final_intervals'] += 1
    # A changed raw source must fail the complete relation even though all
    # locally regenerated net updates still follow the old canonical slots.
    frame = policy.frames[-1]
    old = data.boundaries[frame.first]
    saved = data.raw.values[old.raw_count]
    data.raw.values[old.raw_count] = saved + '00'
    counts['semantic_rejections'] += rejected(lambda: checked_source(
        data, frame.first, frame.last, arena, frame.start, counts))
    data.raw.values[old.raw_count] = saved
    arena.collect(arena.potential())
    assert arena.audit() == arena.objects.keys()
    counts['profiles'] += 1


def arithmetic(counts):
    for weights in product((1, 2, 3, 5, 9), repeat=6):
        stack, prefix, squared, normalized = [], 0, 0, Fraction(0)
        for weight in weights:
            mass = weight
            while stack and stack[-1].bit_length() <= mass.bit_length():
                child = stack.pop()
                mass += child
                assert 2 * mass > 3 * child
            stack.append(mass)
            prefix += weight
            squared += mass * mass
            normalized += Fraction(mass * mass, prefix)
            assert squared <= 3 * prefix * prefix and normalized <= 24 * prefix
            height = (prefix + 2).bit_length() + 1
            circuit = 1 << (3 * mass * height * height - 1).bit_length()
            buffer = capped_buffer(circuit, prefix)
            assert buffer <= min(circuit, prefix) < 2 * buffer
            assert Fraction(circuit, buffer) <= 2 * max(1, Fraction(circuit, prefix))
            counts['buffer_checks'] += 1
        counts['weighted_sequences'] += 1


def main():
    counts = dict(profiles=0, publications=0, snapshot_union_checks=0,
                  endpoint_difference_checks=0, complete_replays=0, replayed_rows=0,
                  old_tree_opening_positions=0, detached_final_intervals=0,
                  semantic_rejections=0, weighted_sequences=0, buffer_checks=0)
    for budget in (16, 128, 512):
        exercise(budget, counts)
    arithmetic(counts)
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
