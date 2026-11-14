"""Detached snapshot forks: exact old update proofs and immutable root parity."""

from dataclasses import replace
from hashlib import sha256
import json
import weakref

from .batch_openings import net_open, net_read
from .buffered_transition import verify_update
from .check_streamed_primitives import rejected
from .semantic_batches import Producer, public
from .snapshot_replay import Replay, path_union_bound


def fingerprint(proof):
    return sha256(repr(proof).encode()).hexdigest()


def main():
    counts = dict(profiles=0, replay_runs=0, replay_updates=0, old_slot_answers=0,
                  union_bounds=0, invalid_rejections=0, loaded_controls=0)
    for budget in (16, 64, 256):
        producer = Producer(width=16, budget=budget)
        reference = weakref.ref(producer)
        arena = producer.net.arena
        checkpoints, expected = [], {}
        for batch in range(18):
            if batch in (0, 3, 8, 13):
                cp = producer.net.checkpoint
                arena.root('saved-' + str(batch), cp.handle)
                checkpoints.append(cp)
            labels = (str(batch % 9).encode(), b'a', str(batch + 10).encode())
            raw = b','.join(labels) + b'|payload'
            old, _, packet = producer.batch((raw, b'|zero') if batch % 5 == 0 else (raw,))
            for position, update in enumerate(packet.updates, old.net.cut):
                expected[position] = (update.new, fingerprint(update.proof))
        rows = tuple(producer.source.rows)
        final = public(producer.net.checkpoint)
        del producer, packet, update
        assert reference() is None
        # Remove the oracle's live controls and last root. Only explicit saved
        # immutable starts remain in the graph used by the replay algorithm.
        for name in tuple(arena.roots):
            if not name.startswith('saved-'):
                arena.root(name, None)
        arena.collect(arena.potential())
        arena.audit()
        counts['profiles'] += 1
        for start_index, cp in enumerate(checkpoints):
            original = arena.reachable([cp.handle])
            latest = {}
            for row in rows[:cp.cut]:
                latest[row.slot] = row.position
            slots = tuple(range(cp.slots))
            initial = net_open(arena, cp, slots)
            assert net_read(public(cp), slots, initial)[0] == tuple(latest[s] for s in slots)
            for reset in range(2):
                replay = Replay(arena, cp, 'fork-' + str(start_index))
                assert replay.net.loaded_controls == 1
                for row in rows[cp.cut:]:
                    before = arena.potential()
                    old, new, proof = replay.step(row.slot)
                    assert (public(new), fingerprint(proof)) == expected[row.position]
                    verify_update(public(old), row.slot, public(new), proof)
                    replay.net.audit_lazy()
                    reached = arena.audit()
                    assert arena.potential() <= max(before, 6 * len(reached))
                    changed = arena.reachable([new.handle]) - original
                    assert len(changed) <= path_union_bound(new.capacity, new.cut - cp.cut)
                    counts['union_bounds'] += 1
                    counts['replay_updates'] += 1
                assert public(replay.checkpoint) == final
                counts['loaded_controls'] += replay.net.loaded_controls
                counts['replay_runs'] += 1
                replay.close()
                counts['invalid_rejections'] += rejected(lambda: replay.step(0))
                assert arena.reachable([cp.handle]) == original
                proof = net_open(arena, cp, slots)
                assert proof == initial
                assert net_read(public(cp), slots, proof)[0] == tuple(latest[s] for s in slots)
                counts['old_slot_answers'] += len(slots)
                arena.audit()
            counts['invalid_rejections'] += rejected(lambda: Replay(arena, replace(cp, root='0' * 64)))
        arena.collect(arena.potential())
        assert arena.audit() == arena.objects.keys()
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
