"""Exact finite algebra/probability checks; no native format or performance change."""

import argparse
from fractions import Fraction
import hashlib
from itertools import combinations, product
import json
from math import comb
from pathlib import Path


def polynomial_remainder(value, modulus):
    while value.bit_length() >= modulus.bit_length():
        value ^= modulus << (value.bit_length() - modulus.bit_length())
    return value


def polynomial_product(left, right):
    result = 0
    while right:
        if right & 1:
            result ^= left
        left <<= 1
        right >>= 1
    return result


def polynomial_gcd(left, right):
    while right:
        left, right = right, polynomial_remainder(left, right)
    return left


def field_multiply(left, right, degree, modulus):
    result = 0
    for _ in range(degree):
        if right & 1:
            result ^= left
        right >>= 1
        left <<= 1
        if left >> degree:
            left ^= modulus
    return result


def irreducibility_check(degree, modulus):
    # Rabin's criterion, not a probabilistic primality/irreducibility test.
    assert modulus.bit_length() == degree + 1 and modulus & 1
    factors = set()
    remaining = degree
    divisor = 2
    while divisor * divisor <= remaining:
        if remaining % divisor == 0:
            factors.add(divisor)
        while remaining % divisor == 0:
            remaining //= divisor
        divisor += 1
    if remaining > 1:
        factors.add(remaining)
    required = {degree // prime for prime in factors}
    power = 2
    gcds = {}
    for exponent in range(1, degree + 1):
        power = polynomial_remainder(polynomial_product(power, power), modulus)
        if exponent in required:
            gcds[exponent] = polynomial_gcd(power ^ 2, modulus)
            assert gcds[exponent] == 1
    assert power == 2
    return {"degree": degree, "modulus_hex": hex(modulus),
            "prime_divisors_of_degree": sorted(factors),
            "gcd_at_frobenius_powers": gcds, "final_frobenius_residue": power}


def subset_transform(frequency, bits, supersets=False):
    result = frequency.copy()
    for bit in range(bits):
        step = 1 << bit
        for block in range(0, 1 << bits, step * 2):
            for lower in range(block, block + step):
                if supersets:
                    result[lower] += result[lower + step]
                else:
                    result[lower + step] += result[lower]
    return result


def bonferroni(n, buckets):
    return (Fraction(n, buckets) - Fraction(comb(n, 2), buckets**2)
            + Fraction(comb(n, 3), buckets**3))


def field_cases(degree, modulus):
    irreducibility = irreducibility_check(degree, modulus)
    size = 1 << degree
    multiply = [[field_multiply(x, y, degree, modulus) for y in range(size)]
                for x in range(size)]
    for x, y in product(range(size), repeat=2):
        assert multiply[x][y] == polynomial_remainder(polynomial_product(x, y), modulus)
    for x in range(1, size):
        assert len(set(multiply[x])) == size

    # Store P(x)=((a3*x+a2)*x+a1)*x for every coefficient triple and x.
    values = []
    for a3, a2, a1 in product(range(size), repeat=3):
        row = []
        for x in range(size):
            value = multiply[multiply[multiply[a3][x] ^ a2][x] ^ a1][x]
            square = multiply[x][x]
            direct = multiply[a3][multiply[square][x]] ^ multiply[a2][square] ^ multiply[a1][x]
            assert value == direct
            row.append(value)
        values.append(row)
    seeds = size**3
    assert len(values) == seeds

    # Every full output distribution, not merely the zero probability.
    joints = {}
    for width in range(1, 4):
        cases = 0
        for points in combinations(range(1, size), width):
            histogram = [0] * size**width
            for row in values:
                encoded = 0
                for point in points:
                    encoded = size * encoded + row[point]
                histogram[encoded] += 1
            assert all(count == size**(3 - width) for count in histogram)
            cases += 1
        joints[width] = cases

    # For every q, coefficient translation is a bijection and accounts for all
    # P(q+delta)+P(q). This catches a false claim about P(0) being uniform.
    translations = 0
    for query in range(size):
        transformed = set()
        for a3, a2, a1 in product(range(size), repeat=3):
            source = (a3 * size + a2) * size + a1
            b2 = a2 ^ multiply[a3][query]
            b1 = a1 ^ multiply[a3][multiply[query][query]]
            target = (a3 * size + b2) * size + b1
            transformed.add(target)
            for delta in range(size):
                assert values[source][query ^ delta] ^ values[source][query] == values[target][delta]
                translations += 1
        assert len(transformed) == seeds

    # Projected zero sets are generally NOT vector subspaces: P is cubic, not
    # binary linear. Integer subset transforms exhaust all difference sets.
    bits = size - 1
    all_points = (1 << bits) - 1
    unions = {}
    zero_sets = {}
    moments = 0
    direct_checks = 0
    for output_bits in range(1, degree + 1):
        buckets = 1 << output_bits
        frequency = [0] * (1 << bits)
        for row in values:
            zero = sum(1 << (x - 1) for x in range(1, size) if row[x] & (buckets - 1) == 0)
            frequency[zero] += 1
        subset_sums = subset_transform(frequency, bits)
        superset_sums = subset_transform(frequency, bits, supersets=True)
        assert subset_sums[-1] == superset_sums[0] == seeds
        unions[output_bits] = [seeds - subset_sums[all_points ^ mask] for mask in range(1 << bits)]
        zero_sets[output_bits] = sum(count > 0 for count in frequency)
        for width in range(1, 4):
            for points in combinations(range(bits), width):
                mask = sum(1 << point for point in points)
                assert superset_sums[mask] * buckets**width == seeds
                moments += 1
        probes = {0, 1, 3, 7, all_points, all_points // 3,
                  *[1 << bit for bit in range(bits)]}
        for mask in probes:
            direct = sum(any(mask >> (x - 1) & 1 and row[x] & (buckets - 1) == 0
                             for x in range(1, size)) for row in values)
            assert direct == unions[output_bits][mask]
            direct_checks += 1

    absent = present = full_field = 0
    maxima = {}
    for mask in range(1, 1 << bits):
        other = mask.bit_count()
        # Independent exact formula: a nonzero degree-three polynomial with
        # root zero has at most two further roots. Three specified other roots
        # force the unique all-zero coefficient seed.
        expected_union = other * size**2 - comb(other, 2) * size + comb(other - 1, 2)
        assert unions[degree][mask] == expected_union
        full_field += 1
        for is_present in (False, True):
            distinct = other + int(is_present)
            if 2 * distinct > size:
                continue
            output_bits = (2 * distinct - 1).bit_length()
            buckets = 1 << output_bits
            probability = Fraction(unions[output_bits][mask], seeds)
            assert probability <= bonferroni(other, buckets)
            if distinct == 1:
                assert not is_present and probability == Fraction(1, 2)
            else:
                assert probability <= Fraction(7, 16)
            tag = (distinct, is_present)
            maxima[tag] = max(maxima.get(tag, Fraction(0)), probability)
            present += int(is_present)
            absent += int(not is_present)
    assert maxima[2, False] == Fraction(7, 16)
    # A present singleton has no other key and therefore no collision event.
    assert all(row[0] == 0 for row in values)
    assert all(unions[width][0] == 0 for width in unions)
    return {"field": irreducibility, "seeds": seeds, "field_product_cross_checks": size**2,
            "full_joint_distribution_cases": joints, "translation_value_checks": translations,
            "projected_zero_set_counts": zero_sets, "projected_collision_moment_cases": moments,
            "direct_union_cross_checks": direct_checks, "full_field_union_formulas": full_field,
            "absent_difference_sets": absent, "present_nonempty_difference_sets": present,
            "empty_difference_cases": degree,
            "maxima_by_distinct_and_presence": [
                {"distinct": d, "query_present": present, "exact_maximum": str(maximum)}
                for (d, present), maximum in sorted(maxima.items())]}


def algebraic_envelope():
    for distinct in range(2, 65537):
        buckets = 1 << (2 * distinct - 1).bit_length()
        envelope = Fraction(19, 48) + Fraction(1, 16 * distinct) + Fraction(1, 24 * distinct**2)
        assert bonferroni(distinct, buckets) <= bonferroni(distinct, 2 * distinct) == envelope
        gap = Fraction((2 * distinct + 1) * (distinct - 2), 48 * distinct**2)
        assert Fraction(7, 16) - envelope == gap >= 0
    differences = 0
    for width in range(2, 13):
        buckets = 1 << width
        for other in range(buckets // 2):
            forward = Fraction(buckets**2 - other * buckets + comb(other, 2), buckets**3)
            assert bonferroni(other + 1, buckets) - bonferroni(other, buckets) == forward > 0
            differences += 1
    for collisions in range(4097):
        upper = collisions - comb(collisions, 2) + comb(collisions, 3)
        assert int(collisions > 0) <= upper
        if collisions:
            assert upper == 1 + comb(collisions - 1, 3)
    return {"density_envelopes": 65535, "positive_forward_differences": differences,
            "pointwise_bonferroni_cases": 4097, "uniform_bound": "7/16",
            "singleton_without_shortcut": "1/2"}


P = Fraction(7, 16)


def forest_mass(roots, splits):
    numerator = roots * comb(2 * splits + roots, splits)
    count, remainder = divmod(numerator, 2 * splits + roots)
    assert remainder == 0
    return count * P**splits * (1 - P)**(roots + splits)


def tail_bound(roots, splits):
    return min(1, 64 * Fraction(9, 8)**roots * Fraction(63, 64)**splits)


def branching_cases():
    finite = []
    for height, roots in [(1, 1), (2, 1), (3, 1), (2, 2), (3, 2)]:
        per_tree = (1 << height) - 1
        nodes = roots * per_tree
        histogram = [0] * (nodes + 1)
        for mask in range(1 << nodes):
            stack = [(root * per_tree, 0, 0) for root in range(roots)]
            splits = 0
            while stack:
                offset, node, depth = stack.pop()
                if depth < height and mask >> (offset + node) & 1:
                    splits += 1
                    stack.extend([(offset, 2 * node + 1, depth + 1),
                                  (offset, 2 * node + 2, depth + 1)])
            histogram[splits] += 7**mask.bit_count() * 9**(nodes - mask.bit_count())
        denominator = 16**nodes
        assert sum(histogram) == denominator
        expectation = sum(Fraction((roots + 2 * k) * mass, denominator)
                          for k, mass in enumerate(histogram))
        assert expectation == roots * sum((2 * P)**level for level in range(height + 1))
        assert expectation <= 8 * roots
        below = Fraction(0)
        for threshold in range(nodes + 1):
            tail = Fraction(sum(histogram[threshold:]), denominator)
            assert tail <= 1 - below <= tail_bound(roots, threshold)
            below += forest_mass(roots, threshold)
        finite.append({"height": height, "roots": roots, "masks": 1 << nodes,
                       "expected_visits": str(expectation)})

    # Complete-forest thresholds include values where the geometric bound is
    # below one; checking only tiny thresholds would be nearly vacuous here.
    complete = []
    for roots in [1, 2, 4, 8]:
        below = Fraction(0)
        nontrivial = 0
        for threshold in range(513):
            bound = tail_bound(roots, threshold)
            assert 0 <= 1 - below <= bound
            nontrivial += int(bound < 1)
            below += forest_mass(roots, threshold)
        assert nontrivial > 0
        complete.append({"roots": roots, "thresholds": 513,
                         "bounds_strictly_below_one": nontrivial})

    # Source/seed order is left child, right child, parent; query order differs.
    # Each conditional choice can depend on every previous outcome.
    independent = [1 - P, P * (1 - P)**2, 2 * P**2 * (1 - P), P**3]
    maximum = Fraction(0)
    for policy in range(128):
        histogram = [Fraction(0)] * 4
        masses = []
        for outcome in range(8):
            numerator = 1
            prior = 0
            for step in range(3):
                slot = (1 << step) - 1 + prior
                probability = 7 * (policy >> slot & 1)
                bit = outcome >> step & 1
                numerator *= probability if bit else 16 - probability
                prior |= bit << step
            mass = Fraction(numerator, 16**3)
            masses.append(mass)
            left, right, parent = (outcome >> bit & 1 for bit in range(3))
            histogram[parent * (1 + left + right)] += mass
        assert sum(masses) == 1
        for subset in range(1, 8):
            assert sum(masses[outcome] for outcome in range(8)
                       if outcome & subset == subset) <= P**subset.bit_count()
        for threshold in range(4):
            assert sum(histogram[threshold:]) <= sum(independent[threshold:])
        expectation = sum((1 + 2 * k) * mass for k, mass in enumerate(histogram))
        assert expectation <= 1 + 2 * P + 4 * P**2
        maximum = max(maximum, expectation)
    return {"finite_forests": finite, "complete_tail_cases": complete,
            "adaptive_policies": 128, "adaptive_maximum_expected_visits": str(maximum),
            "expected_visits_per_root_bound": "8", "tail_geometric_ratio": "63/64"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    fields = [field_cases(3, 0b1011), field_cases(4, 0b10011)]
    concrete_field = irreducibility_check(256, (1 << 256) | (1 << 10) | (1 << 5) | (1 << 2) | 1)
    envelope = algebraic_envelope()
    branching = branching_cases()
    evidence = {"kind": "finite-exact-cubic-collision-and-density-two-diagnostic", "passed": True,
                "family": "pi_ell(a3*x^3+a2*x^2+a1*x) over GF(2^kappa), three uniform field coefficients",
                "scope": "finite field algebra, all coefficient seeds, joint distributions, translated differences, projected collision sets, Bonferroni envelope and finite/adaptive branching laws",
                "finite_fields": fields, "degree_256_irreducibility": concrete_field,
                "algebraic_envelope": envelope, "branching": branching,
                "routing_seed_bits": "3*kappa", "horner_field_multiplications_per_bucket": 3,
                "native_protocol": "unchanged factor 16 with 80-byte multiply-add-high seed",
                "critical_condition": "density-two singleton intervals must stop using an authenticated exact key; bare d=1 collisions have probability 1/2",
                "not_validated": ["machine-checked unbounded probability theorem", "native cubic arithmetic or singleton proof integration", "uniform random seed generation", "full source/index semantic authentication", "bit-complexity or wall-clock improvement", "allocator usage", "cryptographic security", "novelty or SOTA improvement"],
                "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    args.evidence.write_text(json.dumps(evidence, indent=2) + "\n")
    print(json.dumps({"passed": True, "seeds": sum(row["seeds"] for row in fields),
                      "full_joint_distributions": sum(sum(row["full_joint_distribution_cases"].values()) for row in fields),
                      "translation_value_checks": sum(row["translation_value_checks"] for row in fields),
                      "density_difference_sets": sum(row["absent_difference_sets"] + row["present_nonempty_difference_sets"] for row in fields),
                      "branching_masks": sum(row["masks"] for row in branching["finite_forests"]),
                      "complete_tail_thresholds": sum(row["thresholds"] for row in branching["complete_tail_cases"]),
                      "degree_256_irreducible": True}))


if __name__ == "__main__":
    main()
