#!/usr/bin/env python3
"""Distinct singleton colliders under the unchanged integer-hash log wire.

Selected common-multiplier tapes demonstrate a mechanism. They are not
independent honest coins, nor samples of the covering theorem's good event.
"""

import argparse
from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import importlib
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True


class SelectedTape:
    def __init__(self, bits):
        self.output_bits = bits

    def getrandbits(self, bits):
        if bits == 2:
            return 0  # legal deterministic walk direction
        assert bits > self.output_bits
        # Coins maps this to the odd multiplier 2^(w-r)-1.
        return (1 << (bits - self.output_bits)) - 1


def fixture(A, B, C, H, k, b, r, q, counts):
    U, scale = 1 << (H - k), 1 << (H - 2)
    start, hot_count = 3 * scale // 2, (k + 1) * b
    hot = list(range(2, hot_count + 2))
    assert hot_count <= U - 2 and start + 2 * hot_count < 3 * scale
    assert 2 <= q < U and q not in hot
    options = dict(mode='mechanism', sigma=0, record_bits=256,
                   b=b, r=r, cap=64, encoding='hash')
    profile = dict(version='uniform-radix-refresh-raw-v1', word_bits=24,
                   count_limit=1000000, options=options)
    producer = A.Producer(C.CONFIG, profile, C.Mapper(), SelectedTape(r))
    replay = A.Replay(C.CONFIG, profile, C.Mapper())
    reader, records = A.Reader(C.CONFIG, profile), []

    def label(slot):
        return 'registered-' + str(slot)

    def append(labels, increment=None):
        old = producer.index.controller.rows
        raw = C.raw(labels, len(records))
        producer.append(raw)
        replay.feed_tapes(deepcopy(producer.drain_tapes()))
        replay.append(bytes(bytearray(raw)))
        records.append(raw)
        if increment is not None:
            assert producer.index.controller.rows == old + increment
        counts['raw_records'] += 1

    for slot in range(2, U):
        append([label(slot)])
        assert producer.index.controller.slots == slot + 1
    controller = producer.index.controller
    assert controller.rows == 3 * U - 4 <= start
    while controller.rows < start:
        append([], 1)
    assert controller.activated_scales[-1] == scale
    assert controller.engine.profile[1:4] == (b, H, r)
    C.publish(producer, replay)
    for slot in hot:
        append([label(slot)], 2)
    cp = C.publish(producer, replay)
    assert controller.rows == start + 2 * hot_count
    assert controller.activated_scales[-1] == scale
    handle = producer.original(cp)['handle']
    base = handle['state']['k']
    assert base == start + (2 * k + 1) * b
    w = controller.engine.profile[4]
    assert H + 1 <= w < 2 * (H + 1)
    Q, multiplier = 1 << w, (1 << (w - r)) - 1

    def fingerprint(x, a):
        return ((a * x) % Q) >> (w - r)

    ref, lanes, private, pending_all = handle['ref'], [], set(), []
    for depth in range(k):
        body = controller.archive[ref]
        span = 1 << (H - depth - 1)
        assert body['kind'] == 'node' and body['lo'] == 0 and body['span'] == 2 * span
        received, forwarded, size, _, _, *fields = body['components'][0]
        positions = [p for p, key in enumerate(controller.source[:base]) if key < span]
        pending = positions[forwarded:received]
        expected = list(range(start + (2 * k - 2 * depth - 1) * b,
                              start + (2 * k - 2 * depth + 1) * b))
        assert pending == expected and size == 2 * b
        support = Counter(controller.source[p] for p in pending)
        ordinary = sorted(set(support) - {1})
        assert support[1] == b and len(ordinary) == b
        assert all(support[x] == 1 for x in ordinary)
        assert not private.intersection(ordinary)
        private.update(ordinary)
        assert fields[0] == multiplier
        # The target residue and q are fixed by the fixture, before input.
        target = [x for x in ordinary if x % (1 << r) == q % (1 << r)]
        assert len(target) == 1
        colliders = [x for x in sorted(support) if fingerprint(x, multiplier) == fingerprint(q, multiplier)]
        assert colliders == target and q not in support and 1 not in colliders
        lanes.append(dict(depth=depth, positions=pending, ordinary=ordinary,
                          support=sorted(support), multiplier=multiplier,
                          singleton_collider=target[0]))
        pending_all.extend(pending)
        ref = body['refs'][0]
        counts['literal_integer_singleton_lanes'] += 1
    assert len(set(pending_all)) == len(pending_all) == 2 * b * k
    assert len({tuple(lane['support']) for lane in lanes}) == k
    assert len({lane['singleton_collider'] for lane in lanes}) == k
    prover = controller.prover()
    index_proof = prover.prove(handle, q)
    row = B.verify(producer.ctx, cp['index']['root'], cp['index']['rows'], U, q, index_proof)
    assert row is not None and row < start
    assert prover.false_positives >= k and prover.windows >= k and prover.selected >= 2 * b * k
    assert all(node['kind'] == 'node' and node['buffer'] is not None for node in index_proof['nodes'][:k])
    counts['original_index_false_hit_proofs'] += 1
    counts['mandatory_target_occurrences'] += 2 * b * k
    key = C.key_for(C.CONFIG['mapper_id'], label(q).encode())
    expected_raw = C.oracle(records, cp['N'], key)
    assert len(expected_raw) == 1
    proof = producer.latest(cp, key)
    assert reader.latest(cp, key, proof) == (True, expected_raw[0])
    counts['original_raw_latest_checks'] += 1
    for _ in range(64):
        append([], 1)
    C.publish(producer, replay)
    producer.detach()
    assert producer.index.controller is None
    assert producer.locator is None and producer.current_rows is None
    assert producer.latest(cp, key) == proof
    assert reader.latest(cp, key, proof) == (True, expected_raw[0])
    assert reader.range(cp, key, 0, cp['N'], producer.range(cp, key, 0, cp['N'])) == expected_raw
    pos = expected_raw[0]['raw_position']
    assert reader.positional(cp, pos, producer.positional(cp, pos)) == expected_raw[0]['raw']
    counts['detached_historical_queries'] += 3
    counts['full_raw_fixtures'] += 1
    result = dict(H=H, k=k, b=b, r=r, U=U, w=w, multiplier=multiplier, cold_query=q,
                  activation=start, complete_rows=cp['index']['rows'], completed_base=base,
                  raw_checkpoint_size=cp['N'], final_raw_size=len(records), lanes=lanes,
                  false_positives=prover.false_positives, decoded_windows=prover.windows,
                  selected_occurrences=prover.selected, distinct_support_groups=k,
                  distinct_singleton_groups=k, selected_mechanism_tape=True,
                  independent_honest_coins=False, covering_good_event_claimed=False)
    print(json.dumps(dict(fixture=result)), file=sys.stderr, flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', type=Path, required=True)
    parser.add_argument('--oracle', type=Path, required=True)
    parser.add_argument('--parent-manifest', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(args.reference.resolve()))
    A, B = importlib.import_module('raw_adapter'), importlib.import_module('random_index')
    spec = importlib.util.spec_from_file_location('integer_collider_raw_oracle', args.oracle.resolve())
    C = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = C
    spec.loader.exec_module(C)
    counts = Counter()
    fixtures = [fixture(A, B, C, *case, counts) for case in
                [(12, 3, 2, 1, 10), (13, 3, 3, 2, 15), (14, 4, 2, 1, 12)]]
    parent = json.loads(args.parent_manifest.read_text())
    data = (root / parent['parent_full_manifest']).read_bytes()
    assert sha256(data).hexdigest() == parent['parent_full_manifest_sha256']
    identities = json.loads(data)['artifacts']
    identities.update(parent['artifacts'])
    dependencies = {}
    own = Path(__file__).resolve().parent
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(root) and not path.is_relative_to(own):
                blob = path.read_bytes()
                name = str(path.relative_to(root))
                identity = dict(bytes=len(blob), sha256=sha256(blob).hexdigest())
                assert identity == identities[name], name
                dependencies[name] = identity
    result = dict(utc=datetime.now(timezone.utc).isoformat(), counts=dict(counts), fixtures=fixtures,
                  loaded_reference_dependencies=dependencies,
                  original_integer_hash_wire=True, independent_full_raw_replay=True,
                  fingerprint_or_root_replaced=False, field_hash_countermodel=False,
                  selected_tapes_are_probability_trials=False, detached_same_process=True,
                  child_process_query_executed=False, probability_proved_by_experiment=False,
                  timings=False, sota_improvement=False)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(counts=dict(counts), output=str(args.output)), sort_keys=True))


if __name__ == '__main__':
    main()
