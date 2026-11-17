#!/usr/bin/env python3
"""Check FIFO proof lengths and fresh-pair movements on canonical raw histories."""

import argparse
from collections import Counter
from dataclasses import asdict
import json
from pathlib import Path

import check_selective_raw as raw
from cold_fifo_witness import Geometry, SourceTrace, label
import fifo_buffer_archive as fifo
import persistent_node_deltas as radix


def residuals(profile, frames):
    """Get the path heights and lengths from already verified wire frames."""
    lengths = {}
    for frame in frames:
        if frame.header[:1] == b'H':
            fields = fifo.Reader(profile, frame.header, b'H', len(frame.header))
            _, height, _, _, pending = (fields.number() for _ in range(5))
            assert height not in lengths
            lengths[height] = pending
    return lengths


def cold_open(tree, geometry, row_numbers, source_row):
    snapshot = tree.snapshot()
    requests = (geometry.key,)
    frames = fifo.prove_batch(snapshot, requests)
    work = Counter()
    ordinal, = fifo.verify_batch(snapshot.pin, requests, frames, work)
    assert row_numbers[ordinal] == source_row
    lengths = residuals(tree.p, frames)
    assert sum(lengths.values()) == work['decoded_pairs']
    assert all(lengths[j] == geometry.threshold // 2 for j in geometry.levels)
    return work['decoded_pairs']


def check_radix(tree, geometry, keys, counts):
    # The comparator does stopped dirty marking. Independently enumerate every
    # required interval, including the marker, before checking its hash calls.
    height, degree = tree.height, tree.p.d
    paths = [{key // degree**j for key in (*keys, 1)} for j in range(1, height + 1)]
    lower = 0
    for j in range(1, height + 1):
        if degree**j <= geometry.slots // (2 * geometry.batch):
            assert len({key // degree**j for key in keys}) == geometry.batch
            lower += geometry.batch
    before = tree.p.work['branch_hash_calls']
    tree.publish()
    digests = tree.p.work['branch_hash_calls'] - before
    assert digests == sum(map(len, paths)) >= lower > 0
    counts['exact_radix_publication_unions'] += 1
    counts['materialized_branch_digests'] += digests
    counts['disjoint_working_branch_digests'] += lower


def exercise(geometry, packing, coalesce, counts):
    original = raw.example_suite(threshold=2)
    original = raw.Suite(original.config, dict(original.source, word_bits=32, count_limit=1 << 20),
                         threshold=2)
    trace = SourceTrace(original)
    digit_bits = geometry.degree.bit_length() - 1
    profile = fifo.Profile(24, digit_bits, packing, geometry.threshold, 32, 1)
    tree = fifo.Tree(profile)
    row_numbers = []

    def append(pairs):
        for slot, canonical in pairs:
            tree.append(slot)
            row_numbers.append(canonical)
        assert len(row_numbers) == tree.rows

    prefill = []
    for batch in geometry.introduce():
        pairs = trace.admit(batch, coalesce)
        prefill.extend(slot for slot, _ in pairs)
        append(pairs)
    assert tree.slots == len(trace.replay.current) == geometry.slots
    assert trace.replay.rows.count == 2 * (geometry.slots - 2) + geometry.slots
    expected_key = raw.key_for(original.config['mapper_id'], label(geometry.key))
    assert trace.replay.current[geometry.key]['key'] == expected_key
    old_row = trace.replay.index.last[geometry.key]
    prep = 0
    for batch in geometry.shape(prefill):
        assert len(batch) == len(set(batch)) == geometry.batch and geometry.key not in batch
        pairs = trace.admit(batch, coalesce)
        assert sorted(slot for slot, _ in pairs if slot != 1) == sorted(batch)
        assert sum(slot == 1 for slot, _ in pairs) == (1 if coalesce else len(batch))
        append(pairs)
        prep += len(batch)

    # A concrete coalesced radix using a different admissible degree. Its
    # child-directory grammar only affects costs above the changed-node count.
    direct = radix.Tree(radix.Profile(4 if geometry.degree != 4 else 8, 32))
    for slot, canonical in enumerate(trace.replay.index.last):
        direct.assign(slot, canonical)
    direct.publish()
    cold_open(tree, geometry, row_numbers, old_row)
    fresh = []
    decoded = []
    work_keys = set()
    for batch in geometry.sweep():
        assert len(batch) == geometry.batch and work_keys.isdisjoint(batch)
        work_keys.update(batch)
        pairs = trace.admit(batch, coalesce)
        for slot, canonical in pairs:
            if slot != 1:
                fresh.append(tree.rows)
            append([(slot, canonical)])
            direct.assign(slot, canonical)
        assert trace.replay.index.last[geometry.key] == old_row
        decoded.append(cold_open(tree, geometry, row_numbers, old_row))
        check_radix(direct, geometry, batch, counts)
    assert work_keys == set(range(geometry.slots // 2, geometry.slots))
    assert len(fresh) == len(work_keys)
    depth = max(0, ((len(fresh) // (4 * geometry.threshold)).bit_length() - 1) // digit_bits)
    assert depth > 0
    upper_capacity = geometry.threshold * (geometry.degree**depth - 1) // (geometry.degree - 1)
    shallow = sum(tree.moves[i] < depth for i in fresh)
    assert shallow <= upper_capacity <= len(fresh) // 4
    moves = sum(tree.moves[i] for i in fresh)
    assert moves >= (len(fresh) - upper_capacity) * depth
    final = tree.image()
    assert len(final) == geometry.slots
    assert all(row_numbers[final[i]] == last for i, last in enumerate(trace.replay.index.last))
    lower = len(geometry.levels) * (geometry.threshold // 2)
    assert min(decoded) >= lower
    counts['verified_live_fifo_reads'] += len(decoded)
    counts['exact_fixed_node_residuals'] += len(geometry.levels) * len(decoded)
    counts['fresh_working_rows'] += len(fresh)
    counts['fresh_pair_transfers'] += moves
    return dict(geometry=asdict(geometry), packing=packing, coalesced_projection=coalesce,
                fixed_heights=geometry.levels, preparation_raw_records=prep,
                canonical_rows=trace.replay.rows.count, effective_pairs=tree.rows,
                sweep_queries=len(decoded), minimum_disclosed_pairs=min(decoded),
                required_pairs_per_read=lower, fresh_rows=len(fresh),
                tested_depth=depth, shallower_rows=shallow, maximum_shallower=upper_capacity,
                fresh_transfers=moves)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    assert __debug__
    cases = ((Geometry(512, 2, 5, 2), 1),
             (Geometry(1024, 4, 9, 4), 2),
             (Geometry(4096, 8, 17, 4), 2))
    counts = Counter()
    results = [exercise(geometry, packing, mode, counts)
               for geometry, packing in cases for mode in (False, True)]
    result = dict(passed=True, profiles=results, counts=dict(counts),
                  coalesced_results_use_effective_to_source_row_table=True,
                  timing_run=False, complete_sota_confirmed=False)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps(dict(passed=True, counts=dict(counts)), indent=2))


if __name__ == '__main__':
    main()
