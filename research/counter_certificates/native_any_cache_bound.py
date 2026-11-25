"""Price arbitrary old-root word placements from a tight coverage support on a shared native graph."""

from fractions import Fraction
from math import isqrt
from packed_digit_runs import require


def field_sums(jobs, paid, kept, sources, terminals, from_above):
    values = [0] * len(jobs.child)
    if from_above:
        order, edges = reversed(range(len(values))), jobs.child
    else:
        order, edges = range(len(values)), jobs.parents
    for v in order:
        if v in paid:
            continue
        incoming = terminals[v] if v in kept else values[v] + sources[v]
        if incoming:
            for u in edges[v]:
                values[u] += incoming
    return values


def supports(jobs, paid, kept, need, work, weights, grid):
    zero = [0] * len(need)
    ancestors = field_sums(jobs, paid, kept, zero, [a * d for a, d in zip(weights, need)], True)
    below = field_sums(jobs, paid, kept, zero, [a * w for a, w in zip(weights, work)], False)
    return [weights[v] * d * w if v in kept else grid * d * w + ancestors[v] * w + d * below[v]
            for v, (d, w) in enumerate(zip(need, work))]


def bound(jobs, selected, budget, prepaid=(), *, price=None, eligible=None, rounds=32, grid=4096):
    paid, kept = set(prepaid), set(selected)
    allowed = (set(range(len(jobs.child))) if eligible is None else set(eligible)) - paid
    require(kept <= allowed and 0 <= budget <= len(allowed) and rounds > 0 and grid > 0,
            "invalid anchor, quota or coefficient grid")
    need, work = jobs.factors(paid | kept)
    losses = [d * w for d, w in zip(need, work)]
    anchor = jobs.cost(paid | kept)
    if price is None:
        guess = min((losses[p] for p in kept), default=0)
    else:
        price = Fraction(price)
        require(price >= 0, "a storage quote must be nonnegative")
        guess = price.numerator // price.denominator
    coeff = [0] * len(work)
    for p in kept:
        coeff[p] = min(grid, grid * guess // losses[p]) if losses[p] else grid
    best = None
    best_coeff = None
    progression = []
    zero = [0] * len(work)
    for i in range(rounds):
        score = supports(jobs, paid, kept, need, work, coeff, grid)
        intercept = grid * anchor + sum(score[p] for p in kept)
        if price is None:
            adversary = set(sorted(allowed, key=lambda v: (-score[v], v))[:budget])
            lower = Fraction(intercept - sum(score[v] for v in adversary), grid)
        else:
            q, d = price.numerator, price.denominator
            adversary = {v for v in allowed if score[v] * d > grid * q}
            lower = Fraction((intercept - sum(score[v] for v in adversary)) * d + grid * q * len(adversary), grid * d)
        if best is None or lower > best:
            best = lower
            best_coeff = [coeff[p] for p in sorted(kept)]
        progression.append(str(lower))
        contested = adversary - kept
        anc = field_sums(jobs, paid, kept, [need[v] if v in contested else 0 for v in range(len(work))], zero, True)
        sub = field_sums(jobs, paid, kept, [work[v] if v in contested else 0 for v in range(len(work))], zero, False)
        active = 0
        step = max(1, grid // (3 + isqrt(i + 1)))
        for p in kept:
            grad = (0 if p in adversary else losses[p]) - anc[p] * work[p] - sub[p] * need[p]
            if not losses[p] or not grad:
                continue
            move = max(1, step * abs(grad) // losses[p])
            new = max(0, min(grid, coeff[p] + (move if grad > 0 else -move)))
            active += new != coeff[p]
            coeff[p] = new
        if not active:
            break
    return best, dict(grid=grid, coefficients=best_coeff, progression=progression)
