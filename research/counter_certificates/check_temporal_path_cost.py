#!/usr/bin/env python3
"""Realized complete Merkle paths on legitimate cold-key raw-source traces.

This is an unsigned cost kernel over the separately certified source adapter.
It establishes a cost of this proof grammar, not a lower bound for all logs.
"""

import argparse
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path

import check_selective_raw as raw
from linear_belt import Topology
import temporal_slot_forest as forest
import temporal_slot_source as source


def digits(n, base):
    out = []
    while n:
        n, remainder = divmod(n, base)
        out.append(remainder)
    return out


def mountain_checks(counts):
    for size in range(1, 2049):
        topology, depth = Topology(size), 0
        node = topology.root
        while node.count > 1:
            node, _ = topology.children(node)
            depth += 1
        assert node.start == 0
        assert depth >= max(0, (size+1).bit_length()-2)
        counts['first_mountain_path_checks'] += 1


def exercise(base, height, counts):
    original = raw.example_suite(threshold=2)
    profile = dict(original.source, word_bits=32, count_limit=65535)
    suite = source.Suite(raw.Suite(original.config, profile, threshold=2), base)
    epochs = base**(height+1)-1
    batch = (height+1).bit_length()  # ceil(log2(height+2))
    fresh_count = batch*(epochs-2)

    # Workload generation, not a protocol operation or an inverse-hash oracle.
    labels, nonce = {}, 0
    while len(labels) < fresh_count+3:
        label = b'temporal-path-cost/'+nonce.to_bytes(8, 'big')
        key = raw.key_for(suite.config['mapper_id'], label)
        if key > raw.MARKER:
            labels.setdefault(key, label)
        nonce += 1
    ordered = sorted(labels.items())
    fence, cold, probe = ordered[0], ordered[-2], ordered[-1]
    fresh = ordered[1:-2]
    assert len(fresh) == fresh_count and raw.MARKER < fence[0] < cold[0] < probe[0]
    role = source.Auditor(suite, raw.decode_labels)

    def publish():
        checkpoint = role.prepare()
        snap = forest.Snapshot(checkpoint.index, tuple(role.forest.frontier))
        role.finish(checkpoint)
        return checkpoint, snap

    publish()
    role.append(raw.encode_record([cold[1]], b'cold'))
    role.append(raw.encode_record([fence[1]], b'fence'))
    cp, snap = publish()
    assert cp.rows == 8 and role.current[2]['key'] == cold[0]
    assert role.current[3]['key'] == fence[0]
    original_cold = deepcopy(role.current[2])
    original_ordinal = role.index.last[2]
    assert original_cold['next'] is None
    query_work, prover_work, per_height = Counter(), Counter(), Counter()
    prefix_count, lower_sum, complete_paths, first_paths, largest_paths = 0, 0, 0, 0, 0

    for n in range(3, epochs+1):
        start = (n-3)*batch
        for _, label in fresh[start:start+batch]:
            role.append(raw.encode_record([label], b'fresh'))
            counts['own_raw_fresh_records'] += 1
        cp, snap = publish()
        assert cp.index.epochs == n and cp.rows == 8+3*batch*(n-2)
        assert role.current[2] == original_cold and role.index.last[2] == original_ordinal
        counts['unchanged_application_row_checks'] += 1
        if n < base**height:
            continue

        before = role.forest.work.copy()
        proof = forest.prove(snap, 2, prover_work)
        work = Counter()
        assert forest.read(suite.temporal, cp.index, 2, proof, work) == original_ordinal
        assert role.forest.work == before
        assert original_cold['key'] < probe[0] and original_cold['next'] is None
        assert len(proof.maps) == len(proof.frontier) == sum(digits(n, base))
        assert len(proof.maps[-1].openings) == 1
        assert proof.maps[-1].openings[0].pair == (2, original_ordinal)
        paths = sum(len(opening.siblings) for part in proof.maps for opening in part.openings)
        assert paths == work['map_path_hashes']
        lower, zero_paths = 0, 0
        widths = Counter()
        for descriptor, part in zip(reversed(proof.frontier), proof.maps):
            if descriptor.start == 0:
                assert part == proof.maps[-1]
                continue
            width = descriptor.stop-descriptor.start
            assert descriptor.start >= 2 and descriptor.size == batch*width+2
            assert [opening.index for opening in part.openings] == [0, 1]
            assert part.openings[0].pair[0] == 1 and part.openings[1].pair[0] >= 3
            floor = max(0, width.bit_length()-2)
            assert len(part.openings[0].siblings) >= floor
            zero_paths += len(part.openings[0].siblings)
            widths[width] += 1
            counts['genuine_adjacent_newer_exclusions'] += 1
        for j in range(height):
            multiplicity = digits(n, base)[j]
            assert widths[base**j] == multiplicity
            lower += multiplicity*max(0, (base**j).bit_length()-2)
            per_height[j] += multiplicity
        assert paths >= zero_paths >= lower
        prefix_count += 1
        lower_sum += lower
        complete_paths += paths
        first_paths += zero_paths
        largest_paths = max(largest_paths, paths)
        query_work.update(work)
        counts['cold_live_tip_slot_reads'] += 1
        counts['never_seen_application_gap_checks'] += 1

    weights = sum(max(0, (base**j).bit_length()-2) for j in range(height))
    expected = base**height*(base-1)**2*weights//2
    assert prefix_count == (base-1)*base**height
    assert lower_sum == expected
    assert all(per_height[j] == base**height*(base-1)**2//2 for j in range(height))
    assert complete_paths == query_work['map_path_hashes'] >= first_paths >= expected
    assert query_work['hash_input_bytes'] > 32*query_work['hash_calls']
    assert cp.rows < suite.limit and cp.index.epochs <= suite.temporal.limit
    counts['exact_digit_sum_identities'] += 1
    return dict(base=base, height=height, batch_records=batch, epochs=epochs,
                source_rows=cp.rows, queried_prefixes=prefix_count,
                closed_form_path_lower_bound=expected, actual_index_zero_gap_paths=first_paths,
                actual_complete_map_paths=complete_paths, largest_complete_path_count=largest_paths,
                query_work=dict(query_work), prover_work=dict(prover_work),
                construction=dict(role.forest.work))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    counts = Counter()
    mountain_checks(counts)
    profiles = [exercise(base, height, counts) for base, heights in
                ((2, range(3, 8)), (4, range(2, 5))) for height in heights]
    result = dict(passed=True, counts=dict(counts), profiles=profiles,
                  theory_scope='literal temporal sorted-map/MMB proof grammar at fixed base',
                  source_semantics='own raw replay; separately certified adapter',
                  isolated_kernel_uses_certificates=False, timing_run=False,
                  claims_global_lower_bound=False, claims_complete_sota=False,
                  claims_novelty=False, concrete_pq_security=False)
    Path(args.output).write_text(json.dumps(result, indent=2, sort_keys=True)+'\n')
    print(json.dumps(dict(passed=True, counts=dict(counts), profiles=len(profiles))))


if __name__ == '__main__':
    main()
