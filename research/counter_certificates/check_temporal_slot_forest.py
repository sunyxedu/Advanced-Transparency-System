#!/usr/bin/env python3
"""Exact temporal map/forest grammar, old reads and full cost ledgers."""

import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import random

import temporal_slot_forest as forest


def rejected(call, counts, name):
    try:
        call()
    except (AssertionError, ValueError, TypeError, IndexError, AttributeError):
        counts[name] += 1
        return
    raise AssertionError(name)


def maps(counts):
    p, work = forest.Profile(sha256(b'map-test').digest()), Counter()
    for keys in ((), (7,), (2, 7, 11, 23, 29)):
        run = forest.Run(p, 0, 1, 0, 40, tuple((k, i) for i, k in enumerate(keys)), work)
        for key in range(32):
            proof = run.prove(key)
            expected = keys.index(key) if key in keys else None
            assert forest.map_read(p, run.descriptor, key, proof) == expected
            counts['map_membership_or_gap_reads'] += 1
            if proof.openings:
                first = proof.openings[0]
                bad = replace(proof, openings=(replace(first, pair=(first.pair[0], 39)),)+proof.openings[1:])
                if bad != proof:
                    rejected(lambda: forest.map_read(p, run.descriptor, key, bad), counts, 'modified_map_row_rejections')
                rejected(lambda: forest.map_read(p, run.descriptor, key,
                         replace(proof, openings=proof.openings+proof.openings)), counts, 'extra_map_openings')
        if len(keys) > 2:
            first, third = run.prove(keys[0]).openings[0], run.prove(keys[2]).openings[0]
            genuine = forest.MapProof((first, third))
            rejected(lambda: forest.map_read(p, run.descriptor, 5, genuine), counts, 'genuine_nonadjacent_rejections')
    return dict(work)


def exercise(base, counts):
    p = forest.Profile(sha256(b'forest-test').digest(), base)
    builder, values, saved = forest.Forest(p), [], []
    rng, row, queries = random.Random(1729+base), 0, Counter()
    for epoch in range(96):
        dirty = {}
        for i in range(1 if epoch == 0 else (0 if epoch % 9 == 0 else 5+epoch % 7)):
            slot = len(values) if not values or rng.randrange(4) == 0 else rng.randrange(len(values))
            if slot == len(values):
                values.append(row)
            else:
                values[slot] = row
            dirty[slot] = row
            row += 1
        snapshot = builder.publish(tuple(sorted(dirty.items())), row, len(values))
        assert sum(run.descriptor.size for run in snapshot.runs) <= row
        assert sum(run.descriptor.end-run.descriptor.begin for run in snapshot.runs) == row
        requested = sorted({0, len(values)//2, len(values)-1})
        for slot in requested:
            proof = forest.prove(snapshot, slot, queries)
            assert forest.read(p, snapshot.pin, slot, proof, queries) == values[slot]
            counts['current_forest_reads'] += 1
            for bad in (replace(proof, maps=proof.maps[:-1]),
                        replace(proof, maps=proof.maps+(proof.maps[-1],)),
                        replace(proof, frontier=proof.frontier[:-1])):
                rejected(lambda bad=bad: forest.read(p, snapshot.pin, slot, bad), counts, 'truncated_or_extra_forest_rejections')
            if len(proof.maps) > 1:
                rejected(lambda: forest.read(p, snapshot.pin, slot, replace(proof, maps=proof.maps[1:])),
                         counts, 'missing_newer_exclusion_rejections')
            descriptor = proof.frontier[-1]
            for field, value in (('size', descriptor.size+1), ('end', descriptor.end+1),
                                 ('start', descriptor.start+1), ('root', b'\xff'*32)):
                bad = replace(proof, frontier=proof.frontier[:-1]+(replace(descriptor, **{field:value}),))
                rejected(lambda bad=bad: forest.read(p, snapshot.pin, slot, bad), counts, 'changed_descriptor_rejections')
        if epoch < 10 or epoch % 7 == 0 or epoch == 95:
            saved.append((snapshot, tuple(values)))
        if epoch and saved[0][0].pin != snapshot.pin:
            old = saved[0][0]
            rejected(lambda: forest.read(p, snapshot.pin, 0, forest.prove(old, 0)),
                     counts, 'genuine_old_frontier_rejections')
    depth, n = 0, builder.epochs
    while n >= base:
        depth, n = depth+1, n//base
    work = builder.work
    assert work['created_map_entries'] <= work['base_map_entries']*(depth+1)
    assert work['merged_input_entries'] <= work['base_map_entries']*depth
    assert work['merge_comparisons'] <= 4*work['merged_input_entries']*(1+base.bit_length())
    assert work['created_map_hash_cells'] <= 2*work['created_map_entries']
    assert work['publication_descriptor_copies'] <= builder.epochs*(base-1)*(depth+1)
    assert work['hash_input_bytes'] > 32*work['hash_calls']
    builder.detach()
    for snapshot, oracle in saved:
        for slot, expected in enumerate(oracle):
            proof = forest.prove(snapshot, slot, queries)
            assert forest.read(p, snapshot.pin, slot, proof, queries) == expected
            counts['detached_old_forest_reads'] += 1
    rejected(lambda: forest.read(replace(p, context=sha256(b'other').digest()), snapshot.pin,
                                  0, forest.prove(snapshot, 0)), counts, 'wrong_source_profile_rejections')
    return dict(base=base, rows=row, slots=len(values), epochs=96,
                construction=dict(work), queries=dict(queries))


def path_counts(counts):
    examples = []
    for k in range(3, 9):
        p = forest.Profile(sha256(b'path-cost').digest())
        builder = forest.Forest(p)
        for e in range((1 << k)-1):
            snapshot = builder.publish(((e, e),), e+1, e+1)
        work = Counter()
        proof = forest.prove(snapshot, 0)
        assert forest.read(p, snapshot.pin, 0, proof, work) == 0
        assert work['opened_maps'] == k
        assert work['map_path_hashes'] >= sum(max(0, j-1) for j in range(k))
        examples.append(dict(epochs=snapshot.pin.epochs, forest_maps=k,
                             merkle_path_hashes=work['map_path_hashes'], full_hash_input_bytes=work['hash_input_bytes']))
        counts['explicit_full_path_cost_examples'] += 1
    return examples


def exhaustion(counts):
    p = forest.Profile(sha256(b'limit').digest(), bits=8)
    builder = forest.Forest(p)
    builder.publish(((0, 0),), 1, 1)
    for _ in range(254):
        builder.publish((), 1, 1)
    state = builder.pin, tuple(builder.frontier), dict(builder.work)
    for pairs, rows, slots in (((), 1, 1), (((0, True),), 2, 1), (((0, 255),), 256, 1)):
        rejected(lambda: builder.publish(pairs, rows, slots), counts, 'exhaustion_before_mutation')
        assert state == (builder.pin, tuple(builder.frontier), dict(builder.work)) and not builder.closed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    assert __debug__, 'Run without -O.'
    counts = Counter()
    map_work = maps(counts)
    profiles = [exercise(base, counts) for base in (2, 3, 4, 8)]
    examples = path_counts(counts)
    exhaustion(counts)
    result = dict(passed=True, counts=dict(counts), profiles=profiles, map_work=map_work,
                  complete_map_path_examples=examples, timing_run=False, claims_complete_sota=False,
                  unaudited_sortedness_proof=False, paper_wire_compatibility=False)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True)+'\n')
    print(json.dumps(dict(passed=True, counts=dict(counts)), sort_keys=True))


if __name__ == '__main__':
    main()
