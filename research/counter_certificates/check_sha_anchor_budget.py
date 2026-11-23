"""Exhaust literal accepted suffix chains and compare their global sparse-anchor minimax cost."""

from itertools import combinations, combinations_with_replacement, product
import json
from random import Random

from sha256_prefix_work import padded
from sha_anchor_budget import Record, optimize


def subsets(n):
    return (t for k in range(n + 1) for t in combinations(range(n), k))


def enumerate_costs(records):
    anchors = [(j, i) for j, r in enumerate(records) for i in range(1, r.blocks)]
    tasks = [(j, i) for j, r in enumerate(records) for i in range(1, r.data_blocks + 1)]
    states, at = [], 0
    for r in records:
        states.append(at)
        at += r.blocks
    base = sum(1 << (states[j] + r.blocks - 1) for j, r in enumerate(records) if r.prove_length)
    costs = [[at + 1] * (len(tasks) + 1) for _ in range(len(anchors) + 1)]
    families = list(subsets(len(tasks)))
    checked = 0
    for saved in subsets(len(anchors)):
        endpoints = [[r.blocks] for r in records]
        for k in saved:
            r, i = anchors[k]
            endpoints[r].append(i)
        checks = []
        for j, i in tasks:
            end = min(q for q in endpoints[j] if q >= i)
            steps = ((1 << (end - i + 1)) - 1) << (states[j] + i - 1)
            if records[j].length_on_access:
                steps |= 1 << (states[j] + records[j].blocks - 1)
            checks.append(steps)
        maxima = [0] * (len(tasks) + 1)
        for cohort in families:
            visited = base
            for idx in cohort:
                visited |= checks[idx]
            maxima[len(cohort)] = max(maxima[len(cohort)], visited.bit_count())
        for q, num in enumerate(maxima):
            costs[len(saved)][q] = min(costs[len(saved)][q], num)
        checked += len(families)
    for w, curve in enumerate(costs):
        for q, cost in enumerate(curve):
            computed, placed = optimize(records, w, q)
            assert sum(map(len, placed)) <= w and computed == cost, (records, w, q, computed, cost)
    return checked


def large_allocations():
    rng = Random(2391)
    trials = 0
    for _ in range(250):
        modes = [rng.randrange(3) for _ in range(3)]
        records = [Record(64 * rng.randint(7, 48) + 10, mode == 1, mode == 2) for mode in modes]
        w, q = rng.randint(1, 12), rng.randint(1, 24)
        expected = inf = sum(r.blocks for r in records) + 1
        for k1 in range(w + 1):
            for k2 in range(w - k1 + 1):
                use = k1, k2, w - k1 - k2
                increments = []
                for r, count in zip(records, use):
                    parts = min(count + 1, r.effective)
                    small, extra = divmod(r.effective, parts)
                    gaps = [small + 1] * extra + [small] * (parts - extra)
                    gaps[0] += int(r.length_on_access)
                    increments.extend(gaps)
                val = sum(r.prove_length for r in records) + sum(sorted(increments, reverse=True)[:q])
                expected = min(expected, val)
                trials += 1
        assert expected < inf and optimize(records, w, q)[0] == expected
    return trials


def math():
    for n in range(1, 2049):
        rec = Record(n, False)
        assert len(padded(b"\x00" * (n + 1))) == 64 * rec.blocks
        assert rec.data_blocks * 64 >= n + 1 > (rec.data_blocks - 1) * 64
    lengths = [1, 54, 55, 62, 63, 64, 118, 119, 128, 182]
    cases = 0
    comparisons = 0
    for r in (1, 2):
        for lens in combinations_with_replacement(lengths, r):
            for flags in product(range(3), repeat=r):
                comparisons += enumerate_costs([Record(n, f == 1, f == 2) for n, f in zip(lens, flags)])
                cases += 1
    rng = Random(2452)
    for _ in range(40):
        flags = [rng.randrange(3) for _ in range(3)]
        records = [Record(rng.choice(lengths), f == 1, f == 2) for f in flags]
        comparisons += enumerate_costs(records)
        cases += 1
    paths = [Record(4 * 64 + 9, False), Record(11 * 64 + 9, False)]
    different = [optimize(paths, 3, q) for q in [1, 3]]
    assert [x[0] for x in different] == [4, 11]
    assert [list(map(len, x[1])) for x in different] == [[1, 2], [0, 3]]
    return dict(native_padding_lengths=2048, instances=cases, brute_anchor_and_target_sets=comparisons,
                larger_mixed_allocations=large_allocations(),
                incompatible_optima=different)


def measured(case):
    from check_shared_native_histories import obtain
    from ct_cold_disclosure import TreeHash
    n = {"go": 144, "sabre": 464}[case]
    s = obtain(case, n)
    final = s.sources["ordinary"][1].state
    assert final.size == n and s.tree.at(n).root == final.raw
    assert all(v == s.tree.at(n).subroot(i, 1) for i, v in enumerate(map(TreeHash.leaf, s.raw)))
    profile = {}
    for policy in ("lengths_authenticated", "must_prove_every_length", "must_prove_each_accessed_length"):
        records = [Record(len(x), policy == "must_prove_every_length", policy == "must_prove_each_accessed_length")
                   for x in s.raw]
        qs = [1, 8, 32, n, sum(r.data_blocks for r in records)]
        curve = []
        for w in (0, n // 8, n // 2, n, 2 * n):
            curve.append(dict(available_internal_cvs=w, targets=qs,
                              worst_hash_calls=[optimize(records, w, q)[0] for q in qs]))
        profile[policy] = curve
    return dict(raw_records=n, external_signed_tree_size=s.sources["ordinary"][2],
                native_leaf_root=final.raw.hex(), total_raw_bytes=sum(map(len, s.raw)),
                padded_compressions=sum(r.blocks for r in records),
                pure_padding_blocks=sum(r.blocks - r.data_blocks for r in records), curves=profile)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=("math", "go", "sabre"))
    args = parser.parse_args()
    print(json.dumps(math() if args.case == "math" else measured(args.case), indent=2))
