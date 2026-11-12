#!/usr/bin/env python3
"""Batch checks from real activated images; image certification is a premise.

Full producer/replay copies are fixture oracles, never verifier state.
"""

import argparse
from copy import deepcopy
import importlib
import json
from pathlib import Path
from random import Random
import sys

sys.dont_write_bytecode = True
import check as C
import transition as T


class TrackedCoins:
    @staticmethod
    def make(B, context, seed):
        class Coins(B.Coins):
            def take(self, profile, interval):
                tape = super().take(profile, interval)
                tape['walks'] = C.Observed(tape['walks'])
                tape['seeds'] = C.Observed(tape['seeds'])
                return tape
        return Coins(context, True, B.D, Random(seed))


def clone(B, source, archive, coins, replay=False):
    engine = (B.ReplayEngine if replay else B.Engine)(source.profile, archive, coins)
    engine.node = deepcopy(source.node)
    engine._image_root = source.base[1]
    engine.activate(source.k)
    return engine


def finish_batch(B, engine):
    assert engine.job is not None
    result, _ = B.finish(engine.job)
    engine.base, engine.k = result, engine.k + engine.b
    engine.job = engine.ready = engine.sealed = engine.deadline = None
    return result[1]


def shape(node, boundary):
    if node is None:
        return 0
    if node.count == 0:
        assert node.lo < boundary
    return int(node.count == 0) + sum(shape(x['child'], boundary) for x in node.lanes)


def fixtures(B, batches=24):
    """Yield independently produced/replayed batches from several actual images."""
    for encoding, cap in [('hash', 0), ('hash', 40), ('exact', 40)]:
        for pattern in ['hot', 'mixed']:
            options = dict(mode='mechanism', sigma=8, record_bits=256,
                           b=2, r=2, cap=cap, encoding=encoding)
            context = f'image-{encoding}-{cap}-{pattern}'
            producer = B.Controller(context, True, options, Random(9121))
            replay = B.Controller(context, False, options)
            previous = 0
            while producer.replacements < 5:
                slot = (producer.slots if producer.rows % 5 == 0 else producer.rows % producer.slots
                        ) if pattern == 'mixed' and producer.slots else 0
                producer.append(slot)
                replay.coins.feed(producer.coins.drain())
                replay.append(slot)
                replay.coins.finish_input()
                assert producer.checkpoint()['state'] == replay.checkpoint()['state']
                if producer.replacements == previous:
                    continue
                previous = producer.replacements
                boundary = producer.rows
                assert producer.engine.k == boundary
                allocated_zeros = shape(producer.engine.node, boundary)
                name = f'{context}-a{boundary}'
                coins = TrackedCoins.make(B, name, 26)
                replay_coins = B.Coins(name, False, B.D)
                archive = list(producer.archive)
                engine = clone(B, producer.engine, archive, coins)
                reference = clone(B, replay.engine, None, replay_coins, replay=True)
                slots = producer.slots
                for batch in range(batches):
                    old_full, k, old_root = C.snapshot(engine.node, archive), engine.k, engine.base[1]
                    own = []
                    for i in range(engine.b):
                        row = k + i
                        if pattern == 'mixed' and row % 3 == 0 and slots < engine.capacity:
                            slot, slots = slots, slots + 1
                        else:
                            slot = row % slots if pattern == 'mixed' else 0
                        own.append([slot, row])
                        engine.append(slot, row)
                        replay_coins.feed(coins.drain())
                        reference.append(slot, row)
                        replay_coins.finish_input()
                    tape = engine._batch_tape
                    new_root = finish_batch(B, engine)
                    assert finish_batch(B, reference) == new_root
                    needed = C.captured(engine.node, engine.fresh_start)
                    packet = dict(fixture=name, batch=batch, profile=list(engine.profile),
                                  allocation_boundary=boundary, k=k, old_root=old_root,
                                  own_rows=own, tape=json.loads(json.dumps(tape)),
                                  witness=C.prune(old_full, needed, 0, engine.capacity),
                                  new_root=new_root)
                    expected = dict(captures=len(needed), walk_tokens=tape['walks'].reads,
                                    seed_reads=tape['seeds'].reads,
                                    allocated_zero_nodes_at_activation=allocated_zeros)
                    yield packet, old_full, engine.node, expected


def check_packet(packet):
    return T.verify(packet['profile'], packet['k'], packet['old_root'], packet['own_rows'],
                    packet['tape'], packet['witness'], packet['new_root'],
                    allocation_boundary=packet['allocation_boundary'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.reference.resolve()))
    B = importlib.import_module('random_index')
    names, count, seed_reads, zero_images, omitted_boundary_changes = set(), 0, 0, set(), 0
    for packet, _, _, expected in fixtures(B):
        result = check_packet(packet)
        for key in ['captures', 'walk_tokens', 'seed_reads']:
            assert getattr(result, key) == expected[key], (packet['fixture'], key)
        names.add(packet['fixture'])
        count += 1
        seed_reads += result.seed_reads
        if expected['allocated_zero_nodes_at_activation']:
            zero_images.add(packet['fixture'])
        try:
            wrong = T.verify(packet['profile'], packet['k'], packet['old_root'], packet['own_rows'],
                             packet['tape'], packet['witness'])
            omitted_boundary_changes += wrong.root != result.root or wrong.seed_reads != result.seed_reads
        except ValueError:
            omitted_boundary_changes += 1
    assert count == 720 and len(names) == 30 and zero_images and omitted_boundary_changes
    result = dict(scope='completed batches from trusted actual activated image states',
                  batches=count, image_fixtures=len(names), images_with_allocated_zeros=len(zero_images),
                  seed_reads=seed_reads, omitted_boundary_disagreements=omitted_boundary_changes,
                  independent_full_replay_agreed=True, image_certification_executed=False,
                  raw_composition_executed=False, streaming_verifier=False, timing_claim=False)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
