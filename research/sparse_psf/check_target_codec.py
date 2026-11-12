"""Exhaustive distribution checks; not a cryptographic security experiment."""

import json
from collections import Counter, defaultdict
from fractions import Fraction
from itertools import product
from math import comb

from target_codec import bounded_lift, decode_candidates, lift_candidates


def check_case(q: int, d: int) -> dict:
    radix = 1 << (q - 1).bit_length()
    size = 4 * d
    targets = list(product(range(q), repeat=d))
    zero = (0,) * d
    accepted_by_target = defaultdict(set)
    encoded = Counter()
    failures = 0
    for pool in product(range(radix), repeat=size):
        result = decode_candidates(q, d, pool)
        encoded[result.coefficients] += 1
        if result.accepted:
            accepted_by_target[result.coefficients].add(pool)
        else:
            failures += 1
            assert result.coefficients == zero

    total = radix**size
    expected_failures = sum(
        comb(size, k) * q**k * (radix - q) ** (size - k) for k in range(d)
    )
    assert failures == expected_failures
    successful = total - failures
    assert successful % (q**d) == 0
    fiber_size = successful // (q**d)
    for y in targets:
        assert len(accepted_by_target[y]) == fiber_size
        assert encoded[y] == fiber_size + (failures if y == zero else 0)

    tv = sum(abs(Fraction(encoded[y], total) - Fraction(1, q**d)) for y in targets) / 2
    assert tv == Fraction(failures, total) * (1 - Fraction(1, q**d))

    # A fixed-target lift must be uniform on the FULL candidate-string fiber,
    # not merely have the correct projected coefficient vector.
    lifted = {y: Counter() for y in targets}
    retargetings = 0
    for source_fiber in accepted_by_target.values():
        for pool in source_fiber:
            positions = [i for i, x in enumerate(pool) if x < q][:d]
            for y in targets:
                result = lift_candidates(q, y, pool)
                assert result is not None
                assert all((x < q) == (z < q) for x, z in zip(pool, result))
                assert all(result[i] == pool[i] for i in range(size) if i not in positions)
                assert decode_candidates(q, d, result).coefficients == y
                lifted[y][result] += 1
                retargetings += 1
    for y in targets:
        assert set(lifted[y]) == accepted_by_target[y]
        assert set(lifted[y].values()) == {q**d}

    cap = d * d
    good = (0,) * size
    cap_checks = 0
    for y in targets:
        result = bounded_lift(q, y, [good] * cap)
        assert result.attempts == 1 and not result.fallback
        assert decode_candidates(q, d, result.candidates).coefficients == y
        cap_checks += 1
        if q < radix:
            bad = (radix - 1,) * size
            assert lift_candidates(q, y, bad) is None
            for position in range(cap):
                buffers = [bad] * cap
                buffers[position] = good
                result = bounded_lift(q, y, buffers)
                assert result.attempts == position + 1 and not result.fallback
                assert decode_candidates(q, d, result.candidates).coefficients == y
                cap_checks += 1
            result = bounded_lift(q, y, [bad] * cap)
            assert result.fallback and result.attempts == cap
            assert result.candidates == y + (0,) * (3 * d)
            decoded = decode_candidates(q, d, result.candidates)
            assert decoded.accepted and decoded.coefficients == y
            cap_checks += 1

    # For d=1 the specified outer cap is one. Independently enumerate the
    # whole capped experiment and compare with its exact uniform-fiber mixture.
    capped_distributions = 0
    if d == 1:
        for y in targets:
            actual = Counter(
                bounded_lift(q, y, [pool]).candidates
                for pool in product(range(radix), repeat=size)
            )
            expected = Counter({pool: q**d for pool in accepted_by_target[y]})
            expected[y + (0,) * (3 * d)] += failures
            assert actual == +expected
            capped_distributions += 1

    return {
        "modulus": q,
        "degree": d,
        "bit_chunks_examined": total,
        "converter_failures": failures,
        "target_fiber_size": fiber_size,
        "target_total_variation": str(tv),
        "full_string_retargetings_checked": retargetings,
        "each_successful_lift_preimage_count": q**d,
        "bounded_branch_checks": cap_checks,
        "complete_capped_distributions_checked": capped_distributions,
        "outer_cap_failure_probability": str(Fraction(failures, total) ** cap),
    }


def check_invalid_inputs() -> int:
    cases = [
        lambda: decode_candidates(1, 1, (0,) * 4),
        lambda: decode_candidates(3, 0, ()),
        lambda: decode_candidates(3, 1, (0,) * 3),
        lambda: decode_candidates(3, 1, (0, 0, 0, 4)),
        lambda: decode_candidates(3, 1, (0, 0, 0, True)),
        lambda: lift_candidates(3, (3,), (0,) * 4),
        lambda: bounded_lift(3, (0,), []),
        lambda: bounded_lift(3, (0, 0), [(0,) * 8] * 3 + [(4,) * 8]),
    ]
    for case in cases:
        try:
            case()
        except ValueError:
            pass
        else:
            raise AssertionError("invalid finite input accepted")
    return len(cases)


if __name__ == "__main__":
    results = [check_case(q, d) for q, d in [(2, 1), (3, 1), (5, 1), (7, 1), (3, 2)]]
    print(json.dumps({
        "status": "passed",
        "scope": "Exact target/conditional-lift distributions, not signature or QROM security.",
        "cases": results,
        "total_bit_chunk_strings": sum(x["bit_chunks_examined"] for x in results),
        "total_full_string_retargetings": sum(x["full_string_retargetings_checked"] for x in results),
        "invalid_inputs_rejected": check_invalid_inputs(),
    }, indent=2))
