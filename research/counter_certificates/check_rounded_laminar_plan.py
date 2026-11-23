"""Check the scalable planner with independent subset, original Hall, and binary-encoded subset sum instances."""

from fractions import Fraction
from itertools import combinations
from random import Random

from laminar_window_repair import Demand, Plan
from rounded_laminar_plan import RoundedPlan


def raw_hall(demands, rows):
    # Count distinct neighboring rows independently for every potentially ambiguous support.
    for d in demands:
        local = [((lo, hi), t) for (lo, hi), t in rows.items() if d.lo <= lo < hi <= d.hi]
        for k in range(1, d.radius+1):
            for support in combinations(range(d.lo, d.hi), k):
                assert sum(t for (lo, hi), t in local if any(lo <= p < hi for p in support)) >= k


def partition(n, rng):
    cuts = []
    work = [(0, n)]
    while work:
        a, b = work.pop()
        if rng.randrange(5):
            cuts.append(Demand(a,b,rng.randrange(b-a+1),rng.randrange(b-a+1)))
        if b-a > 1 and rng.randrange(4):
            p = rng.randrange(a+1,b)
            work.extend(((a,p),(p,b)))
    return cuts


def subset_sum_case(values, target):
    # All-unknown-errors specialization. Every length and difference radius is even.
    start = 0
    leaves = []
    for a in values:
        leaves.append(Demand(start,start+4*a,0,a))
        start += 4*a
    root = Demand(0,start,0,2*target)
    assert 0 < target <= sum(values) and len(leaves) >= 2
    layout = Plan(start,[*leaves,root])
    sums = {0}
    for a in values:
        sums.update(v+a for v in tuple(sums))
    gap = min(abs(target-v) for v in sums)
    assert layout.installed[root.interval] == 2*(target-gap)
    return target in sums


def main():
    rng = Random(9162)
    nontrivial = strict = 0
    for _ in range(1200):
        n = rng.randrange(1,33)
        demands = partition(n,rng)
        if demands and rng.randrange(3)==0:
            d = rng.choice(demands)
            demands.append(Demand(d.lo,d.hi,0,rng.randrange(d.hi-d.lo+1)))
        optimum = Plan(n,demands).total
        for tol in (Fraction(1,5), Fraction(1,2), Fraction(1)):
            plan = RoundedPlan(n,demands,tol)
            assert plan.lower <= optimum <= plan.total <= (1+tol)*optimum
            assert plan.maximum_dp_count <= len(demands) / tol
            if n <= 10:
                raw_hall(demands,plan.installed)
            nontrivial += plan.scale > 1
            strict += plan.total > optimum
    yes = no = 0
    for _ in range(140):
        values = [rng.randint(1,12) for _ in range(rng.randrange(2,8))]
        if subset_sum_case(values,rng.randint(1,sum(values))):
            yes += 1
        else:
            no += 1
    # Identical scaled problem with 400-bit endpoints and radii, without expanding its coordinates.
    unit = 1 << 400
    huge = [Demand(0,16*unit,4*unit),Demand(0,14*unit,4*unit),Demand(14*unit,16*unit,2*unit),
            Demand(0,10*unit,2*unit),Demand(10*unit,14*unit,2*unit)]
    p = RoundedPlan(16*unit,huge,Fraction(1,32))
    assert p.lower <= 8*unit <= p.total <= Fraction(33,32)*(8*unit)
    print(dict(plans=3600,scaled=nontrivial,strict_approximation=strict,subset_yes=yes,subset_no=no,
               large_endpoint_bits=(16*unit).bit_length(),large_dp_limit=p.maximum_dp_count))


if __name__ == '__main__':
    main()
