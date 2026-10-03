#!/usr/bin/env python3
"""Exact cost screen for replacing small set commitments by source expansion.

No new commitment/protocol is implemented. Counts are source/geometry oracles,
not timings, allocator estimates, retry forecasts or a cryptographic proof.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess

from check_hereditary_plain import ready_range, literal_cover
from check_raw_queries import labels

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
CUTOFFS = (1, 2, 4, 8, 16, 32, 64, 256)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def rounded_cutoff(distinct):
    if not distinct:
        return 1
    height = (distinct + 1).bit_length()  # ceil(log2(distinct+2))
    return 1 << (min(distinct, height * height).bit_length() - 1)


def geometry_checks():
    partitions = cutoff_checks = 0
    for count in range(97):
        for start in range(count + 1):
            parts = ready_range(start, count, count)
            assert parts == literal_cover(start, count, count)
            assert sum(p.mass for p in parts) == count - start
            per_height = Counter(p.mass.bit_length() - 1 for p in parts)
            assert max(per_height.values(), default=0) <= 4
            levels = (count - start + 1).bit_length()
            for cutoff in CUTOFFS:
                scan = sum(p.mass for p in parts if p.mass <= cutoff)
                remaining = sum(p.mass.bit_length() for p in parts if p.mass > cutoff)
                assert scan <= count - start and scan < 8 * cutoff
                assert remaining <= 4 * levels * levels
                cutoff_checks += 1
            partitions += 1
    return dict(partitions=partitions, cutoff_checks=cutoff_checks)


def exact_build_counts():
    checked = 0
    for height in range(11):
        count = 1 << height
        # Enumerate closing intervals, independently of the closed forms.
        closed = []
        for end in range(1, count + 1):
            mass = 2
            while end % mass == 0:
                closed.append(mass)
                mass *= 2
        assert len(closed) == count - 1 and sum(closed) == count * height
        for j in range(height + 1):
            cutoff = 1 << j
            remaining = [mass for mass in closed if mass > cutoff]
            assert len(remaining) == count // cutoff - 1
            assert sum(remaining) == count * (height - j)
            checked += 1
    return dict(explicit_closure_identities=checked)


def large_symbolic_cases():
    rows = []
    for height in (8, 16, 32, 64, 128, 256, 512, 1024):
        count = 1 << height
        cutoff = 1 << (((height + 1) ** 2).bit_length() - 1)
        j = cutoff.bit_length() - 1
        # Fresh-event canonical snapshot at t=2^H has cut t/2.
        parts = ready_range(count // 2, count, count)
        masses = Counter(p.mass for p in parts)
        expected = Counter({1 << h: 1 for h in range(height - 1)})
        expected[1] += 1
        assert masses == expected
        full = [p for p in parts if p.mass > cutoff]
        query_siblings = sum(2 * max(0, p.mass.bit_length() - 6) for p in full)
        first = max(j + 1, 6)
        last = height - 2
        terms = max(0, last - first + 1)
        closed_form = terms * (first + last - 10) if terms else 0
        assert query_siblings == closed_form
        # A block wide enough for an H-bit address word also leaves the term.
        beta = max(8, (height - 1).bit_length())
        wide_siblings = sum(2 * max(0, p.mass.bit_length() + 2 - beta) for p in full)
        first_wide = max(j + 1, beta - 2)
        wide_terms = max(0, last - first_wide + 1)
        assert wide_siblings == (wide_terms * (first_wide + last + 6 - 2 * beta) if wide_terms else 0)
        # A growing cutoff need not preserve the original log-squared age bound.
        end = count + 2 * cutoff
        suffix = ready_range(count, end, end)
        assert all(p.mass <= rounded_cutoff(p.end) for p in suffix)
        assert max(p.mass for p in suffix) == cutoff
        scan = sum(p.mass for p in suffix)
        assert scan == 2 * cutoff
        # At t=A+2B<2A the fresh snapshot is A/2; p=A-1 is recent.
        assert end < 2 * count and count - 1 >= count // 2
        age_log_squared = (scan + 1).bit_length() ** 2
        rows.append(dict(log2_events=height, fixed_cutoff=cutoff,
                         original_tables=count - 1, remaining_tables=count // cutoff - 1,
                         original_table_rows=count * height,
                         remaining_table_rows=count * (height - j),
                         unchanged_merge_rows=count * height,
                         original_window_query_siblings=sum(2 * max(0, h - 5) for h in range(height - 1)),
                         remaining_window_query_siblings=query_siblings,
                         parameterized_block_bits=1 << beta,
                         parameterized_remaining_query_siblings=wide_siblings,
                         counterexample_gap=scan, counterexample_scan_leaves=scan,
                         counterexample_log2_gap_squared=age_log_squared))
    assert rows[-1]['counterexample_scan_leaves'] > 1000 * rows[-1]['counterexample_log2_gap_squared']
    return rows


def raw_closures(count, pattern, expected):
    # Literal source order and real sets. No native table/classification helper.
    # This deliberately unoptimized oracle is not the proposed online storage.
    seen, stack, events, full, plain, rows = set(), [], 0, 0, 0, 0
    opportunities = {b: [0, 0] for b in CUTOFFS}
    growing = [0, 0]
    key_hash = lambda v: hashlib.sha256(b'ats-raw/key/v1\0' + bytes([41]) * 32 + (8).to_bytes(8, 'big') + v.to_bytes(8, 'big')).digest()
    for i in range(count):
        for key in [None] + sorted(set(labels(i, pattern)), key=key_hash):
            events += 1
            seen.add(key)
            stack.append((1, {key}))
            while len(stack) > 1 and stack[-1][0] == stack[-2][0]:
                right_mass, right = stack.pop()
                left_mass, left = stack.pop()
                mass, keys = left_mass + right_mass, left | right
                stack.append((mass, keys))
                if mass > len(seen):
                    plain += 1
                    continue
                full += 1
                rows += len(keys)
                for b in CUTOFFS:
                    if mass <= b:
                        opportunities[b][0] += 1
                        opportunities[b][1] += len(keys)
                if mass <= rounded_cutoff(len(seen)):
                    growing[0] += 1
                    growing[1] += len(keys)
    assert events == expected['common']['mapped_events']
    current = expected['capped_producer']
    assert len(seen) == current['distinct_keys']
    assert (full, plain, full + plain) == (current['full_classified'], current['plain_classified'], current['classified'])
    assert full + plain == events - events.bit_count()
    assert sum(m for m, _ in stack) == events
    return dict(raw_records=count, pattern=pattern, events=events, distinct=len(seen),
                classified_full=full, classified_plain=plain, full_closed_representative_rows=rows,
                fixed_cutoffs=[dict(cutoff=b, removed_tables=v[0], removed_table_rows=v[1],
                                    remaining_tables=full-v[0], remaining_table_rows=rows-v[1])
                               for b, v in opportunities.items()],
                growing_cutoff=dict(final_cutoff=rounded_cutoff(len(seen)), removed_tables=growing[0],
                                    removed_table_rows=growing[1], remaining_tables=full-growing[0],
                                    remaining_table_rows=rows-growing[1]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', type=Path, default=HERE / 'small-set-cutoff-evidence.json')
    args = parser.parse_args()
    capacity_path = HERE / 'capped-raw-capacity-evidence.json'
    commit = subprocess.check_output(['git', 'rev-parse', 'c7676d3'], cwd=REPO, text=True).strip()
    frozen = subprocess.check_output(['git', 'show', f'{commit}:{capacity_path.relative_to(REPO)}'], cwd=REPO)
    assert frozen == capacity_path.read_bytes()
    capacity = json.loads(frozen)
    assert capacity['passed']
    fixture = HERE / 'check_raw_queries.py'
    assert sha(fixture) == capacity['sources_sha256'][str(fixture.relative_to(REPO))]
    inputs = [Path(__file__), HERE / 'check_hereditary_plain.py', HERE / 'check_raw_queries.py', capacity_path]
    fingerprints = {str(p.relative_to(REPO)): sha(p) for p in inputs}
    evidence = dict(kind='small-set-direct-expansion-cost-screen', passed=False,
                    scope='Exact geometry and source-derived component counts; no Direct backend, crypto validation, total cost saving, allocator estimate or timing',
                    fixed_profile_cost='Changing branch kinds requires new authenticated grammar and mixed owner paths; existing roots and proofs are untouched',
                    construction_scope='All closed FullSet intervals, including jobs not yet started or ready; table row counts are not native service/hash/allocation/retry counts; unchanged run-merging and all common log costs remain charged',
                    limitations=['A constant cutoff changes no total asymptotic exponent',
                                 'A growing log-squared cutoff loses the original gap-sensitive bound',
                                 'Separate per-interval packed Merkle paths retain a quadratic term',
                                 'No lower bound for all authentication schemes or cross-catalog sharing',
                                 'Large symbolic integer cases are not native log instances or concrete security parameters'],
                    pinned_capacity=dict(commit=commit, path=str(capacity_path.relative_to(REPO)), sha256=sha(capacity_path)),
                    sources_sha256=fingerprints)
    try:
        evidence['geometry'] = geometry_checks()
        evidence['construction'] = exact_build_counts()
        evidence['symbolic'] = large_symbolic_cases()
        evidence['raw_fixtures'] = []
        for record in capacity['records']:
            row = record['result']
            if row['backend'] == 'capped' and row['common']['raw_records'] in (4099, 65539):
                evidence['raw_fixtures'].append(raw_closures(row['common']['raw_records'], row['pattern'], row))
        assert len(evidence['raw_fixtures']) == 8
        for name, digest in fingerprints.items():
            assert sha(REPO / name) == digest, name
        evidence['passed'] = True
    except BaseException as error:
        evidence['failure'] = dict(type=type(error).__name__, message=str(error))
        raise
    finally:
        args.evidence.write_text(json.dumps(evidence, indent=2) + '\n')
    print(json.dumps(dict(passed=True, geometry=evidence['geometry'], construction=evidence['construction'],
                          raw_fixtures=len(evidence['raw_fixtures']), symbolic_cases=len(evidence['symbolic']), evidence=str(args.evidence))))


if __name__ == '__main__':
    main()
