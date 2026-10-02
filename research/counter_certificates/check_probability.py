"""Exact finite diagnostics for collision-driven binary searches, not a general proof."""

import argparse
from fractions import Fraction
import hashlib
import json
from math import comb
from pathlib import Path


def forest_counts(roots, limit):
    # Independent recurrence: a forest is a leaf-rooted forest of R-1 trees,
    # or a branching first root followed by a forest of R+1 trees.
    memo = {}

    def count(r, f):
        if r == 0:
            return int(f == 0)
        if f == 0:
            return 1
        if (r, f) not in memo:
            memo[r, f] = count(r - 1, f) + count(r + 1, f - 1)
        return memo[r, f]

    for f in range(limit + 1):
        numerator = roots * comb(2 * f + roots, f)
        denominator = 2 * f + roots
        assert numerator % denominator == 0
        closed = numerator // denominator
        assert count(roots, f) == closed
        assert closed <= (1 << roots) * 4**f


def count_splits(mask, height, roots):
    # Each source tree's internal addresses use ordinary heap numbering.
    per_tree = (1 << height) - 1

    def search(offset, node, depth):
        if depth == height or not (mask >> (offset + node)) & 1:
            return 0
        return 1 + search(offset, 2 * node + 1, depth + 1) + search(offset, 2 * node + 2, depth + 1)

    return sum(search(root * per_tree, 0, 0) for root in range(roots))


def forest_mass(roots, splits, denominator):
    numerator = roots * comb(2 * splits + roots, splits)
    count, remainder = divmod(numerator, 2 * splits + roots)
    assert remainder == 0
    p = Fraction(1, denominator)
    return count * p**splits * (1 - p)**(splits + roots)


def complete_forest_tail_bound(roots, threshold, denominator):
    # Includes the terminal vertices' (1-p) factors. Unlike the coarser
    # witness-only (4p)^f bound, this is nontrivial for any 0<p<1/2.
    p = Fraction(1, denominator)
    z = 4 * p * (1 - p)
    assert 0 < z < 1
    return min(1, (2 * (1 - p))**roots * z**threshold / (1 - z))


def complete_forest_thresholds(denominator):
    cases = 0
    for roots in range(1, 17):
        below = Fraction(0)
        for threshold in range(65):
            tail = 1 - below
            assert 0 <= tail <= complete_forest_tail_bound(roots, threshold, denominator)
            below += forest_mass(roots, threshold, denominator)
            cases += 1
    p = Fraction(1, denominator)
    return {"denominator": denominator, "threshold_cases": cases,
            "tail_geometric_ratio": str(4 * p * (1 - p)),
            "expected_visits_per_root_bound": str(1 / (1 - 2 * p))}


def independent_forest(height, roots, bucket_factor):
    nodes = roots * ((1 << height) - 1)
    denominator = bucket_factor**nodes
    histogram = [0] * (nodes + 1)
    for mask in range(1 << nodes):
        mass = (bucket_factor - 1) ** (nodes - mask.bit_count())
        histogram[count_splits(mask, height, roots)] += mass
    assert sum(histogram) == denominator
    expected_visits = sum(Fraction((roots + 2 * f) * mass, denominator) for f, mass in enumerate(histogram))
    assert expected_visits == roots * sum(Fraction(2, bucket_factor)**level for level in range(height + 1))
    assert expected_visits <= Fraction(bucket_factor * roots, bucket_factor - 2)
    below = Fraction(0)
    for f in range(nodes + 1):
        tail = Fraction(sum(histogram[f:]), denominator)
        assert tail <= min(1, 2**roots * Fraction(4, bucket_factor)**f)
        assert tail <= 1 - below <= complete_forest_tail_bound(roots, f, bucket_factor)
        below += forest_mass(roots, f, bucket_factor)
    return {"height": height, "roots": roots, "bucket_factor": bucket_factor, "masks": 1 << nodes,
            "expected_visits": str(expected_visits), "tail_thresholds": nodes + 1}


def adaptive_three_node_policies(bucket_factor):
    # Chronological order is left internal node, right internal node, parent.
    # Each probability can be 0 or 1/bucket_factor on ALL earlier outcomes:
    # 1 + 2 + 4 history-dependent decisions, hence 2^7 policies.
    # Query order is parent, then its two children, so it is deliberately
    # different from the order in which probabilities are conditioned.
    denominator = bucket_factor**3
    p = Fraction(1, bucket_factor)
    independent = [1 - p, p * (1 - p)**2, 2 * p**2 * (1 - p), p**3]
    assert sum(independent) == 1
    maximum = Fraction(0)
    for policy in range(1 << 7):
        masses = []
        for outcome in range(8):
            probability_numerator = 1
            prior = 0
            for step in range(3):
                history_slot = (1 << step) - 1 + prior
                probability = (policy >> history_slot) & 1
                result = (outcome >> step) & 1
                probability_numerator *= probability if result else bucket_factor - probability
                prior |= result << step
            masses.append(probability_numerator)
        assert sum(masses) == denominator
        for subset in range(1, 8):
            joint = Fraction(sum(mass for outcome, mass in enumerate(masses) if outcome & subset == subset), denominator)
            assert joint <= Fraction(1, bucket_factor ** subset.bit_count())
        expected = Fraction(0)
        histogram = [Fraction(0)] * 4
        for outcome, mass in enumerate(masses):
            left, right, parent = (outcome >> bit & 1 for bit in range(3))
            splits = parent * (1 + left + right)
            histogram[splits] += Fraction(mass, denominator)
            expected += Fraction((1 + 2 * splits) * mass, denominator)
        assert expected <= 1 + 2 * p + 4 * p**2
        for threshold in range(4):
            assert sum(histogram[threshold:]) <= sum(independent[threshold:])
        maximum = max(maximum, expected)
    return {"bucket_factor": bucket_factor, "policies": 128, "outcomes_per_policy": 8, "joint_subsets_per_policy": 7,
            "maximum_expected_visits": str(maximum)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    for roots in range(1, 17):
        forest_counts(roots, 64)
    factors = [3, 4, 8, 16]
    independent = [independent_forest(h, r, factor) for factor in factors
                   for h, r in [(1, 1), (2, 1), (3, 1), (2, 2), (3, 2)]]
    adaptive = [adaptive_three_node_policies(factor) for factor in factors]
    complete = [complete_forest_thresholds(factor) for factor in factors]
    # The all-key, all-time union uses sum_t 1/[t(t+1)]=1. Verify finite
    # partial sums exactly; this is not a proof about infinite adversaries.
    mass = Fraction(0)
    for t in range(1, 1025):
        mass += Fraction(1, t * (t + 1))
        assert mass == Fraction(t, t + 1)
    evidence = {"kind": "finite-exact-collision-search-diagnostic", "passed": True,
                "forest_count_cases": 16 * 65, "independent_forests": independent,
                "complete_forest_tail_thresholds": complete,
                "adaptive_chronological_policies": adaptive, "time_union_partial_sums": 1024,
                "native_bucket_factor": 16,
                "candidate_factors": "3, 4 and 8 are algebraic diagnostics only; the native protocol format remains at factor 16",
                "not_validated": ["general stochastic domination or tail theorem", "uniform random seed generation", "cryptographic soundness", "complete log relation", "performance", "novelty"],
                "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    args.evidence.write_text(json.dumps(evidence, indent=2) + "\n")
    print(json.dumps({"passed": True, "forest_count_cases": evidence["forest_count_cases"],
                      "independent_masks": sum(row["masks"] for row in independent),
                      "tail_threshold_cases": sum(row["threshold_cases"] for row in complete),
                      "adaptive_policies": sum(row["policies"] for row in adaptive)}))


if __name__ == "__main__":
    main()
