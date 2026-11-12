#!/usr/bin/env python3
"""Optional correctness bridge to the preserved November 9 refresh reference.

Example: python3 research/coin_prefix_archive/bridge.py \
    --reference tmp/uniform-radix-raw-2026-11-09

The reference and its preserved dependencies are required, but not modified.
This checks assignment-level state, not a new raw-log wire protocol, runtime
bound, allocator, durable cleanup implementation or signature instantiation.
"""

import argparse
from copy import deepcopy
from dataclasses import replace
import importlib
import json
from pathlib import Path
import pickle
from random import Random
import sys

sys.dont_write_bytecode = True
import check as C


class Observed(list):
    def __init__(self, values):
        super().__init__(values)
        self.reads = 0

    def __getitem__(self, index):
        if type(index) is not int or index != self.reads:
            raise ValueError('coin requests must be sequential')
        value = super().__getitem__(index)
        self.reads += 1
        return value


def specs(ctx, profile, interval, sizes):
    tag = json.dumps([ctx, list(profile), list(interval)], separators=(',', ':')).encode()
    return (C.Spec(tag, 'walk', 2, sizes[0]), C.Spec(tag, 'seed', profile[4], sizes[1]))


def header_fields(header):
    s = header.spec
    return (s.tag.hex(), s.kind, s.bits, s.count, header.root.hex())


def chain(digest, ctx, count, previous, headers):
    return digest('pruned-coin-header-chain-v1', ctx, count, previous,
                  [header_fields(h) for h in headers])


def coin_classes(B):
    original = B.Coins

    class SealedCoins(original):
        def __init__(self, ctx, provider, digest, rng=None):
            super().__init__(ctx, provider, digest, rng)
            assert provider
            self.root = digest('pruned-coin-genesis-v1', ctx)
            self.records = []

        def take(self, profile, interval):
            previous = self.root
            tape = super().take(profile, interval)
            defined = specs(self.ctx, profile, interval, (len(tape['walks']), len(tape['seeds'])))
            trees = [C.Tree(s, tape[name]) for s, name in zip(defined, ('walks', 'seeds'))]
            headers = tuple(t.header for t in trees)
            self.root = chain(self.D, self.ctx, self.count, previous, headers)
            tape['walks'], tape['seeds'] = Observed(tape['walks']), Observed(tape['seeds'])
            self.records.append((tape, trees, headers))
            return tape

    class ReplayCoins:
        def __init__(self, ctx, provider, digest, rng=None):
            assert not provider
            self.ctx, self.provider, self.D = ctx, False, digest
            self.count, self.root = 0, digest('pruned-coin-genesis-v1', ctx)
            self.pending, self.records = [], []

        def feed(self, packets):
            self.finish_input()
            self.pending = list(packets)

        def finish_input(self):
            assert not self.pending, 'unused extra pool packets'

        def take(self, profile, interval):
            assert self.pending, 'missing pool packet'
            packet = self.pending.pop(0)
            expected = specs(self.ctx, profile, interval, B.tape_sizes(profile))
            arrays = []
            for spec, header, opening in zip(expected, packet['headers'], packet['openings']):
                assert header.spec == spec and C.verify(header, opening)
                if not packet['closed']:
                    assert opening.mode == 'full', 'unclosed worker lost future coins'
                arrays.append(Observed(opening.values))
            assert len(arrays) == 2
            self.count += 1
            self.root = chain(self.D, self.ctx, self.count, self.root, packet['headers'])
            tape = dict(tag=[list(profile), list(interval)], walks=arrays[0], seeds=arrays[1])
            self.records.append((tape, packet))
            return tape

        def statement(self):
            self.finish_input()
            return self.count, self.root

        def check_consumption(self, require_all=False):
            for tape, packet in self.records:
                for name, opening in zip(('walks', 'seeds'), packet['openings']):
                    reads = tape[name].reads
                    assert reads <= len(opening.values)
                    if require_all and packet['closed']:
                        assert reads == opening.used, 'wrong final consumption count'

    return original, SealedCoins, ReplayCoins


def without_entropy(cp):
    state = dict(cp['state'])
    del state['entropy']
    return state


def capture(B, original, sealed, options, label):
    ctx = 'pruned-coin-reference/' + label
    B.Coins = original
    baseline = B.Controller(ctx, True, options, Random(5711))
    B.Coins = sealed
    producer = B.Controller(ctx, True, options, Random(5711))
    checkpoints, rows, arrivals, saved = [], [], [], []
    rng = Random(8107)
    for i in range(640):
        if i < 48 or i % 17 == 0:
            slot = producer.slots
        elif i % 7 == 0:
            slot = 0
        elif i % 13 == 0 and producer.coins.records:
            # Public full-pool observation must not count as a machine coin read.
            slot = producer.coins.records[-1][1][1].values[0] % producer.slots
        else:
            slot = rng.randrange(producer.slots)
        producer.append(slot)
        baseline.append(slot)
        cp = deepcopy(producer.checkpoint())
        assert without_entropy(cp) == without_entropy(baseline.checkpoint())
        checkpoints.append(cp)
        rows.append(slot)
        arrivals.append(producer.coins.count)
        if i % 41 == 0 or i in (18, 96, 606):
            saved.append((deepcopy(cp), producer.slots))
        if i >= 606 and producer.engine.job is not None:
            saved.append((deepcopy(cp), producer.slots))
            break

    # Conservative classification: any unfinished generator retains the full pool.
    unclosed = set()
    engines = [producer.engine]
    for job in producer.cleanup:
        if job.gi_frame is not None:
            owner = job.gi_frame.f_locals.get('self')
            if isinstance(owner, B.Engine):
                engines.append(owner)
    for engine in engines:
        if engine.job is not None:
            unclosed.add(id(engine._batch_tape))

    packets, negative = [], []
    counts = dict.fromkeys(('batches', 'closed_batches', 'unclosed_batches', 'walk_reads',
                            'seed_reads', 'frontier_hashes', 'literal_payload_bits',
                            'hybrid_payload_bits', 'retired_or_cancelled_batches'), 0)
    for tape, trees, headers in producer.coins.records:
        closed = id(tape) not in unclosed
        used = [tape[name].reads for name in ('walks', 'seeds')]
        openings = tuple(tree.opening(k, 'prefix' if closed else 'full') for tree, k in zip(trees, used))
        packets.append(dict(headers=headers, openings=openings, closed=closed))
        counts['batches'] += 1
        counts['closed_batches' if closed else 'unclosed_batches'] += 1
        counts['walk_reads'] += used[0]
        counts['seed_reads'] += used[1]
        counts['frontier_hashes'] += sum(len(o.suffix) for o in openings)
        for tree, k in zip(trees, used):
            counts['literal_payload_bits'] += tree.spec.count * tree.spec.bits
            selected = tree.smallest(k) if closed else tree.opening(k, 'full')
            counts['hybrid_payload_bits'] += C.payload_bits(tree.spec, selected)
        if closed and not negative and used[1] > 0 and used[1] < trees[1].spec.count:
            for new_used in (used[1] - 1, used[1] + 1):
                variant = dict(packets[-1])
                variant['openings'] = (openings[0], trees[1].opening(new_used))
                assert C.verify(headers[1], variant['openings'][1])
                negative.append((len(packets) - 1, variant))
    counts['retired_or_cancelled_batches'] = producer.cancelled
    assert counts['closed_batches'] and counts['unclosed_batches']
    assert producer.replacements >= 5 and negative
    state = producer.detach()
    state['tapes'] = []  # Queries do not use any complete random-pool archive.
    bundle = dict(ctx=ctx, options=options, rows=rows, checkpoints=checkpoints,
                  arrivals=arrivals, packets=packets, negative=negative,
                  saved=saved, query_state=state, counts=counts)
    # Serialization drops every tree, mutable controller and unused closed-pool value.
    return pickle.dumps(bundle)


def replay(B, replay_coins, ctx, options, rows, checkpoints, arrivals, packets, limit=None):
    B.Coins = replay_coins
    auditor = B.Controller(ctx, False, options)
    cursor = 0
    limit = len(rows) if limit is None else limit
    for i in range(limit):
        end = arrivals[i]
        auditor.coins.feed(deepcopy(packets[cursor:end]))
        cursor = end
        auditor.append(rows[i])
        assert auditor.checkpoint()['root'] == checkpoints[i]['root']
        auditor.coins.check_consumption()
    if limit == len(rows):
        auditor.coins.check_consumption(require_all=True)
    return limit


def main():
    if not __debug__:
        raise RuntimeError('run without -O')
    parser = argparse.ArgumentParser()
    parser.add_argument('--reference', required=True, type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(args.reference.resolve()))
    B = importlib.import_module('random_index')
    # tape_sizes is defined in the reference support module, not exported by B.
    B.tape_sizes = importlib.import_module('support').tape_sizes
    original, sealed, replay_coins = coin_classes(B)
    fixtures = [('uniform', B.default_options())]
    for cap in (0, 2, 160):
        fixtures.append((f'cap-{cap}', dict(mode='mechanism', sigma=0, record_bits=256,
                                          b=3, r=1, cap=cap, encoding='hash')))
    results, old_queries, rejections, replayed = [], 0, 0, 0
    for label, options in fixtures:
        data = pickle.loads(capture(B, original, sealed, options, label))
        kwargs = {k: data[k] for k in ('ctx', 'options', 'rows', 'checkpoints', 'arrivals', 'packets')}
        replayed += replay(B, replay_coins, **kwargs)
        for limit in (1, 19, 97, 319):
            replayed += replay(B, replay_coins, **kwargs, limit=limit)
        for index, packet in data['negative']:
            bad = list(data['packets'])
            bad[index] = packet
            try:
                replay(B, replay_coins, **{**kwargs, 'packets': bad})
            except (ValueError, IndexError, AssertionError):
                rejections += 1
            else:
                raise AssertionError('incorrect authenticated consumption accepted')
        # The old query provider has immutable bodies and source helpers only.
        provider = B.frozen(data['query_state'])
        for cp, slots in data['saved']:
            for slot in sorted({0, slots // 2, slots - 1}):
                proof = provider.prove(cp, slot)
                answer = B.verify(data['ctx'], cp['root'], cp['state']['t'], slots, slot, proof)
                expected = max(i for i, x in enumerate(data['rows'][:cp['state']['t']]) if x == slot)
                assert answer == expected, (label, slot, answer, expected)
                old_queries += 1
        results.append(dict(fixture=label, **data['counts']))
    print(json.dumps(dict(status='passed', scope='assignment-level preserved-engine bridge; no raw protocol, timing or cryptographic instantiation',
                          replayed_checkpoint_comparisons=replayed, old_queries=old_queries,
                          rejected_authenticated_wrong_consumption=rejections, fixtures=results), indent=2))


if __name__ == '__main__':
    main()
