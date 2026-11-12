#!/usr/bin/env python3
"""Check transition.py against preserved engines, then in a detached process.

Usage: python3 -B research/refresh_transition_witness/check.py \
    --reference tmp/uniform-radix-raw-2026-11-09 --output /tmp/refresh-check

The ignored reference is required only by the fixture producer. This is an
assignment-batch relation check, not full raw replay or an online scheduler.
"""

import argparse
from copy import deepcopy
import importlib
import json
from pathlib import Path
from random import Random
import subprocess
import sys

sys.dont_write_bytecode = True
import transition as T


class Observed(list):
    def __init__(self, values):
        super().__init__(values)
        self.reads = 0

    def __getitem__(self, at):
        assert type(at) is int and at == self.reads
        self.reads += 1
        return super().__getitem__(at)


def snapshot(node, archive):
    """Fixture oracle only: copying the full tree is not an auditor operation."""
    if node is None or not node.count:
        return dict(kind='empty')
    body = archive[node.handle]
    if node.span == 1:
        return dict(kind='leaf', row=node.last)
    lanes = []
    for j, lane in enumerate(node.lanes):
        chronological = [list(entry.pair()) for entry in lane['time']]
        ranks = {row: i for i, (_, row) in enumerate(chronological)}
        lanes.append(dict(component=list(body['components'][j]), time=chronological,
                          order=[ranks[entry.row] for entry in lane['ordered']],
                          next=snapshot(lane['child'], archive)))
    return dict(kind='node', lanes=lanes)


def captured(node, epoch):
    if node is None or getattr(node, '_union_epoch', None) != epoch:
        return set()
    result = {(node.lo, node.span)}
    for lane in node.lanes:
        result.update(captured(lane['child'], epoch))
    return result


def prune(frame, needed, lo, span):
    if frame['kind'] == 'empty':
        return deepcopy(frame)
    if (lo, span) not in needed:
        return dict(kind='opaque')
    out = deepcopy(frame)
    if span > 1:
        for j, lane in enumerate(out['lanes']):
            lane['next'] = prune(frame['lanes'][j]['next'], needed, lo + j * span // 2, span // 2)
    return out


def node_paths(frame, path=()):
    yield path, frame
    if frame['kind'] == 'node':
        for j, lane in enumerate(frame['lanes']):
            yield from node_paths(lane['next'], path + (j,))


def at(frame, path):
    for j in path:
        frame = frame['lanes'][j]['next']
    return frame


def run_packet(packet):
    return T.verify(packet['profile'], packet['k'], packet['old_root'],
                    packet['own_rows'], packet['tape'], packet['witness'], packet['new_root'])


def reject(packet, category):
    frozen = json.dumps(packet, sort_keys=True)
    try:
        run_packet(packet)
    except ValueError as error:
        assert json.dumps(packet, sort_keys=True) == frozen, 'rejection modified input'
        return dict(case=category, reason=str(error))
    raise AssertionError('accepted malformed case: ' + category)


def negatives(packet, old_full, cases):
    witness = packet['witness']
    for path, frame in node_paths(witness):
        if 'missing_used_node' not in cases and path and frame['kind'] in ('node', 'leaf'):
            bad = deepcopy(packet)
            target = at(bad['witness'], path)
            target.clear()
            target['kind'] = 'opaque'
            cases['missing_used_node'] = reject(bad, 'missing_used_node')
        if 'extra_genuine_node' not in cases and frame['kind'] == 'opaque':
            genuine = deepcopy(at(old_full, path))
            if genuine['kind'] == 'node':
                for lane in genuine['lanes']:
                    if lane['next']['kind'] != 'empty':
                        lane['next'] = dict(kind='opaque')
            bad = deepcopy(packet)
            target = at(bad['witness'], path)
            target.clear()
            target.update(genuine)
            result = reject(bad, 'extra_genuine_node')
            if result['reason'] == 'unused genuine old node':
                cases['extra_genuine_node'] = result
        if frame['kind'] != 'node':
            continue
        for j, lane in enumerate(frame['lanes']):
            if len(lane['time']) >= 2 and 'duplicate_permutation' not in cases:
                bad = deepcopy(packet)
                order = at(bad['witness'], path)['lanes'][j]['order']
                order[1] = order[0]
                cases['duplicate_permutation'] = reject(bad, 'duplicate_permutation')
                bad = deepcopy(packet)
                at(bad['witness'], path)['lanes'][j]['order'].reverse()
                cases['unsorted_permutation'] = reject(bad, 'unsorted_permutation')
            if lane['time'] and 'changed_authenticated_row' not in cases:
                bad = deepcopy(packet)
                at(bad['witness'], path)['lanes'][j]['time'][0][1] += 1
                cases['changed_authenticated_row'] = reject(bad, 'changed_authenticated_row')
    if 'wrong_own_input' not in cases and packet['k'] == 0:
        bad = deepcopy(packet)
        bad['own_rows'][0][0] ^= 1
        cases['wrong_own_input'] = reject(bad, 'wrong_own_input')
        for name in ('wrong_claim', 'wrong_old_root', 'wrong_tape_tag', 'short_tape', 'even_seed'):
            bad = deepcopy(packet)
            if name == 'wrong_claim':
                bad['new_root'] = '0' * 64
            elif name == 'wrong_old_root':
                bad['old_root'] = '0' * 64
            elif name == 'wrong_tape_tag':
                bad['tape']['tag'][1][0] += 1
            elif name == 'short_tape':
                bad['tape']['walks'].pop()
            else:
                bad['tape']['seeds'][0] = 2
            cases[name] = reject(bad, name)
    if 'changed_valid_consumed_seeds' not in cases and packet['profile'][9] == 'hash':
        bad = deepcopy(packet)
        high = 1 << (packet['profile'][4] - 1)
        bad['tape']['seeds'] = [seed ^ high for seed in bad['tape']['seeds']]
        result = T.verify(bad['profile'], bad['k'], bad['old_root'], bad['own_rows'],
                          bad['tape'], bad['witness'])
        if result.root != packet['new_root']:
            cases['changed_valid_consumed_seeds'] = reject(bad, 'changed_valid_consumed_seeds')
    if packet['k'] and 'opaque_root' not in cases:
        bad = deepcopy(packet)
        bad['witness'] = dict(kind='opaque')
        cases['opaque_root'] = reject(bad, 'opaque_root')
        bad = deepcopy(packet)
        bad['old_root'] = T.digest('empty', packet['profile'], 0, 1 << packet['profile'][2])
        cases['stale_genuine_root'] = reject(bad, 'stale_genuine_root')


def detached(path):
    """No full-state reference is imported in this execution mode."""
    current, root, k, profile, count = None, None, None, None, 0
    with path.open() as stream:
        for line in stream:
            packet = json.loads(line)
            if current != packet['fixture']:
                current, profile, k = packet['fixture'], packet['profile'], 0
                root = T.digest('empty', profile, 0, 1 << profile[2])
            assert packet['profile'] == profile and packet['old_root'] == root and packet['k'] == k
            result = T.verify(profile, k, root, packet['own_rows'], packet['tape'],
                              packet['witness'], packet['new_root'])
            root, k = result.root, k + profile[1]
            count += 1
    assert 'random_index' not in sys.modules and 'support' not in sys.modules
    return dict(accepted_batches=count, reference_imported=False,
                retained_current_tree=False, retained_source_rows=False)


def fixture(B, profile, name, pattern, packet_stream, cases):
    class TrackedCoins(B.Coins):
        def take(self, profile, interval):
            tape = super().take(profile, interval)
            tape['walks'], tape['seeds'] = Observed(tape['walks']), Observed(tape['seeds'])
            return tape

    coins = TrackedCoins(name, True, B.D, Random(917 + profile[5]))
    replay_coins = B.Coins(name, False, B.D)
    archive = []
    producer = B.Engine(profile, archive, coins)
    replay = B.ReplayEngine(profile, None, replay_coins)
    b, height = profile[1:3]
    rng, rows, pending = Random(1381), [], None
    counts = dict(fixture=name, batches=0, assignments=0, cap_hits=0, leaf_captures=0,
                  peak_old_nodes=0, peak_old_rows=0, peak_captures=0, seed_reads=0,
                  walk_tokens=0, padding_equivalence_checks=0, exact_seed_equivalence_checks=0)
    trusted_root = producer.base[1]
    for row in range(160 * b + 1):
        if pattern == 'hot':
            slot = 0
        elif pattern == 'mixed':
            slot = (row * 17) % (1 << height) if row % 7 == 0 else row % 3
        else:
            slot = rng.randrange(1 << height)
        rows.append(slot)
        producer.append(slot, row)
        replay_coins.feed(coins.drain())
        replay.append(slot, row)
        replay_coins.finish_input()
        assert producer.checkpoint()['state'] == replay.checkpoint()['state']
        if pending is not None and pending['job'].gi_frame is None:
            needed = captured(producer.node, pending['epoch'])
            packet = pending['packet']
            packet['witness'] = prune(pending['old_full'], needed, 0, 1 << height)
            packet['new_root'] = producer.node._captured_ref[1]
            assert packet['new_root'] == replay.node._captured_ref[1]
            # The verifier receives ordinary wire values, not producer objects.
            packet = json.loads(json.dumps(packet))
            assert packet['old_root'] == trusted_root
            result = run_packet(packet)
            assert result.captures == len(needed)
            assert result.seed_reads == pending['tape']['seeds'].reads
            assert result.walk_tokens == pending['tape']['walks'].reads
            trusted_root = result.root
            packet_stream.write(json.dumps(packet, separators=(',', ':')) + '\n')
            counts['batches'] += 1
            counts['assignments'] += b
            counts['cap_hits'] += result.cap_hit
            counts['leaf_captures'] += sum(span == 1 for _, span in needed)
            counts['peak_old_nodes'] = max(counts['peak_old_nodes'], result.old_opened)
            counts['peak_old_rows'] = max(counts['peak_old_rows'], result.old_pending_rows)
            counts['peak_captures'] = max(counts['peak_captures'], result.captures)
            counts['seed_reads'] += result.seed_reads
            counts['walk_tokens'] += result.walk_tokens
            negatives(packet, pending['old_full'], cases)
            # Unused padding affects the outer tape commitment, but does not
            # affect this batch's index root. Do not incorrectly reject it.
            same = deepcopy(packet)
            if result.seed_reads < len(same['tape']['seeds']):
                same['tape']['seeds'][-1] ^= 2
                assert run_packet(same) == result
                counts['padding_equivalence_checks'] += 1
            if profile[9] == 'exact':
                same = deepcopy(packet)
                same['tape']['seeds'] = [seed ^ 2 for seed in same['tape']['seeds']]
                assert run_packet(same) == result
                counts['exact_seed_equivalence_checks'] += 1
            pending = None
        if producer.job is not None and pending is None:
            k = producer.fresh_start - b
            assert producer.base[1] == trusted_root
            pending = dict(job=producer.job, epoch=producer.fresh_start,
                old_full=snapshot(producer.node, archive), tape=producer._batch_tape,
                packet=dict(fixture=name, profile=list(profile), k=k, old_root=producer.base[1],
                            own_rows=[[rows[i], i] for i in range(k, k + b)],
                            tape=json.loads(json.dumps(producer._batch_tape))))
    assert pending is None and counts['batches'] == 160
    assert counts['leaf_captures'] or pattern == 'random'
    if profile[5] == 0:
        assert counts['cap_hits'] > 0
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify-stream', type=Path)
    args = parser.parse_args()
    if args.verify_stream is not None:
        print(json.dumps(detached(args.verify_stream), sort_keys=True))
        return
    if args.reference is None or args.output is None:
        parser.error('supply --reference and --output')
    sys.path.insert(0, str(args.reference.resolve()))
    B = importlib.import_module('random_index')
    args.output.mkdir(parents=True, exist_ok=True)
    packets = args.output / 'packets.jsonl'
    cases, fixtures = {}, []
    specs = [(4, 2, 0, 'hash'), (6, 3, 2, 'hash'),
             (8, 4, 64, 'hash'), (5, 2, 40, 'exact')]
    with packets.open('w') as stream:
        for height, batch, cap, encoding in specs:
            options = dict(mode='mechanism', sigma=8, record_bits=256,
                           b=batch, r=2, cap=cap, encoding=encoding)
            profile = B.parameters(1 << (height - 2), options)
            assert profile[2] == height
            for pattern in ('hot', 'mixed', 'random'):
                name = f'h{height}-b{batch}-c{cap}-{encoding}-{pattern}'
                fixtures.append(fixture(B, profile, name, pattern, stream, cases))
    required = {'missing_used_node', 'extra_genuine_node', 'duplicate_permutation',
                'unsorted_permutation', 'changed_authenticated_row', 'wrong_own_input',
                'wrong_claim', 'wrong_old_root', 'wrong_tape_tag', 'short_tape', 'even_seed',
                'changed_valid_consumed_seeds', 'opaque_root', 'stale_genuine_root'}
    assert set(cases) == required, required - set(cases)
    run = subprocess.run([sys.executable, '-B', str(Path(__file__).resolve()),
                          '--verify-stream', str(packets.resolve())],
                         text=True, capture_output=True, check=True)
    independent = json.loads(run.stdout)
    assert independent['accepted_batches'] == sum(f['batches'] for f in fixtures)
    result = dict(scope='fixed-profile assignment batches only', fixtures=fixtures,
                  negative_cases=list(cases.values()), detached=independent,
                  timing_claim=False, raw_composition_checked=False,
                  image_schedule_checked=False, production_codec=False)
    (args.output / 'results.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(fixtures=len(fixtures), batches=independent['accepted_batches'],
                         assignments=sum(f['assignments'] for f in fixtures),
                         negative_cases=len(cases), detached=independent), sort_keys=True))


if __name__ == '__main__':
    main()
