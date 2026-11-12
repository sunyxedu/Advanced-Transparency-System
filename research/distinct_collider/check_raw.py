#!/usr/bin/env python3
"""Compose a separate field-hash countermodel with actual raw FIFO supports.

The reference producer/replay and query wire KEEP integer multiply-shift.
Field seeds below are selected diagnostic witnesses, never relabeled as the
reference's seeds or as an honest-random probability experiment.
"""

import argparse
from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone
from fractions import Fraction
from hashlib import sha256
import importlib
import importlib.util
import json
from pathlib import Path
from random import Random
import sys

sys.dont_write_bytecode = True
from linear_hash import Field, collision_fiber


def fixture(A, C, H, k, b, r, tape, counts):
    field = Field(16, 0x1100b)
    d, U, scale = H - k, 1 << (H - k), 1 << (H - 2)
    start, hot_count = 3 * scale // 2, (k + 1) * b
    hot = list(range(2, hot_count + 2))
    assert hot_count <= U - 2 and start + 2 * hot_count < 3 * scale
    assert (1 << (d - k * r)) > hot_count + 2
    options = dict(mode='mechanism', sigma=0, record_bits=256,
                   b=b, r=r, cap=64, encoding='hash')
    profile = dict(version='uniform-radix-refresh-raw-v1', word_bits=24,
                   count_limit=1000000, options=options)
    producer = A.Producer(C.CONFIG, profile, C.Mapper(), Random(tape))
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
    j = 2 * k + 1
    base = handle['state']['k']
    assert base == start + j * b
    ref, lanes, private, all_pending = handle['ref'], [], set(), []
    for depth in range(k):
        body = controller.archive[ref]
        span = 1 << (H - depth - 1)
        assert body['kind'] == 'node' and body['lo'] == 0 and body['span'] == 2 * span
        received, forwarded, size, _, _, *fields = body['components'][0]
        positions = [p for p, key in enumerate(controller.source[:base]) if key < span]
        pending = positions[forwarded:received]
        expected = list(range(start + (j - 2 * depth - 2) * b,
                              start + (j - 2 * depth) * b))
        assert pending == expected and size == 2 * b
        support = Counter(controller.source[p] for p in pending)
        ordinary = sorted(set(support) - {1})
        assert support[1] == b and len(ordinary) == b
        assert all(support[key] == 1 for key in ordinary)
        assert not private.intersection(ordinary)
        private.update(ordinary)
        lanes.append(dict(depth=depth, positions=pending, ordinary=ordinary,
                          support=sorted(support), target=ordinary[0],
                          original_integer_seed=fields[0]))
        all_pending.extend(pending)
        ref = body['refs'][0]
        counts['literal_fifo_lanes'] += 1
    assert len(set(all_pending)) == len(all_pending) == 2 * b * k
    assert len({tuple(lane['support']) for lane in lanes}) == k
    targets = [lane['target'] for lane in lanes]
    assert len(set(targets)) == k
    forbidden = {0, 1, *hot}
    rng = Random(1000003 + tape)
    for attempts in range(1, 100001):
        seeds = [rng.randrange(1, field.size) for _ in lanes]
        isolated = all(all(field.fingerprint(seed, x, r) != field.fingerprint(seed, target, r)
                           for x in lane['support'] if x != target)
                       for seed, target, lane in zip(seeds, targets, lanes))
        if not isolated:
            continue
        fiber = collision_fiber(field, seeds, targets, d, r)
        if fiber is not None and fiber.rank == k * r:
            break
    else:
        raise AssertionError('bounded mechanism-witness search exhausted')
    q = fiber.outside(forbidden)
    assert q is not None and 2 <= q < U and q not in hot
    # The whole small query domain is an independent truth-table check.
    literal = {key for key in range(U)
               if all(field.fingerprint(seed, key, r) == field.fingerprint(seed, target, r)
                      for seed, target in zip(seeds, targets))}
    algebraic = {fiber.solution(i) for i in range(1 << len(fiber.basis))}
    assert literal == algebraic and len(literal) == 1 << (d - k * r)
    for seed, lane in zip(seeds, lanes):
        colliders = [key for key in lane['support']
                     if field.fingerprint(seed, key, r) == field.fingerprint(seed, q, r)]
        assert colliders == [lane['target']]
        lane['diagnostic_field_seed'] = seed
        lane['singleton_collider'] = colliders[0]
    counts['distinct_singleton_colliders'] += k
    counts['fallback_occurrences_on_target_lanes'] += 2 * b * k
    key = C.key_for(C.CONFIG['mapper_id'], label(q).encode())
    expected_raw = C.oracle(records, cp['N'], key)
    assert len(expected_raw) == 1
    proof = producer.latest(cp, key)
    assert reader.latest(cp, key, proof) == (True, expected_raw[0])
    counts['original_integer_wire_latest_checks'] += 1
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
    counts['detached_original_integer_wire_checks'] += 3
    counts['full_raw_fixtures'] += 1
    pi = Fraction((1 << (field.degree - r)) - 1, field.size - 1)
    rank_bound = Fraction(((1 << (k * r)) - 1) * (1 << (field.degree - d)), field.size - 1)
    failure_bound = rank_bound + k * b * pi
    result = dict(H=H, k=k, b=b, r=r, subspace_dimension=d, field_degree=field.degree,
                  field_polynomial=field.polynomial, eligible_slots=U-2,
                  activation=start, complete_rows=cp['index']['rows'], completed_base=base,
                  raw_checkpoint_size=cp['N'], final_raw_size=len(records),
                  fixed_original_tape=tape, field_witness_search_attempts=attempts,
                  field_witness_seeds=seeds, targets=targets, cold_query=q,
                  affine_solution_count=len(literal), forbidden_count=len(forbidden),
                  distinct_support_groups=k, distinct_collider_groups=k,
                  non_singleton_target_classes=0, lanes=lanes,
                  union_failure_bound=[failure_bound.numerator, failure_bound.denominator],
                  finite_failure_bound_vacuous=failure_bound >= 1,
                  field_witnesses_selected=True, honest_random_trials=False)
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
    A = importlib.import_module('raw_adapter')
    spec = importlib.util.spec_from_file_location('distinct_collider_raw_oracle', args.oracle.resolve())
    C = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = C
    spec.loader.exec_module(C)
    counts = Counter()
    cases = [(12, 3, 2, 1, 1701), (13, 3, 3, 2, 1702), (14, 4, 2, 1, 1703)]
    fixtures = [fixture(A, C, *case, counts) for case in cases]
    parent = json.loads(args.parent_manifest.read_text())
    identities = {}
    if 'parent_full_manifest' in parent:
        data = (root / parent['parent_full_manifest']).read_bytes()
        assert sha256(data).hexdigest() == parent['parent_full_manifest_sha256']
        identities.update(json.loads(data)['artifacts'])
    identities.update(parent['artifacts'])
    dependencies = {}
    own = Path(__file__).resolve().parent
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(root) and not path.is_relative_to(own):
                data = path.read_bytes()
                name = str(path.relative_to(root))
                identity = dict(bytes=len(data), sha256=sha256(data).hexdigest())
                assert identity == identities[name], name
                dependencies[name] = identity
    result = dict(utc=datetime.now(timezone.utc).isoformat(), counts=dict(counts), fixtures=fixtures,
                  loaded_reference_dependencies=dependencies,
                  raw_input_and_independent_replay_executed=True,
                  field_hash_countermodel_only=True, field_hash_authenticated_wire=False,
                  original_integer_hash_replaced=False, integer_hash_probability_theorem=False,
                  detached_same_process=True, child_process_query_executed=False,
                  probability_bound_established_by_experiment=False,
                  source_routing_lower_bound=False, all_decoder_lower_bound=False,
                  timings=False, sota_improvement=False)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(counts=dict(counts), output=str(args.output)), sort_keys=True))


if __name__ == '__main__':
    main()
