"""Independently enumerate native paths, every competing cache, and true hard and priced optima."""

from fractions import Fraction
from itertools import combinations
from random import Random

from check_native_complete_block_cache import chronology
from native_any_cache_bound import bound, supports
from native_point_cache_gain import Jobs
from native_cone_storage import cone_bound
from native_primary_forest_bound import relax, verify


def check():
    rng = Random(619433)
    cases = 0
    for n in range(4, 10):
        for dates in ([n], sorted({n, *range(2, n, 2)})):
            children, roots, _ = chronology(dates)
            job = Jobs(children, roots, weights=[rng.randint(1, 6) for _ in children], scale_points=True)
            for _ in range(3):
                paid = {v for v in roots if rng.randrange(2)}
                allowed = [v for v in range(len(children)) if v not in paid and rng.randrange(5)]
                k = min(len(allowed), rng.randrange(1, 4))
                chosen = set(rng.sample(allowed, k))
                denominator = 37
                a = [rng.randrange(denominator + 1) if v in chosen else 0 for v in range(len(children))]
                d, w = job.factors(chosen | paid)
                abstract = supports(job, paid, chosen, d, w, a, denominator)
                direct = [0] * len(children)
                for start, mass in enumerate(job.base):
                    todo = [(start, ())]
                    while todo:
                        u, prior = todo.pop()
                        if u in paid:
                            continue
                        path = (*prior, u)
                        hits = chosen.intersection(path)
                        factor = denominator if not hits else a[next(iter(hits))] if len(hits) == 1 else 0
                        for v in path:
                            direct[v] += mass * job.weights[u] * factor
                        todo.extend((v, path) for v in children[u])
                assert all(abstract[v] == direct[v] for v in allowed)
                hard = min(job.cost(paid | set(words)) for words in combinations(allowed, k))
                lower, _ = bound(job, chosen, k, paid, eligible=allowed, rounds=9)
                assert lower <= hard
                # The copy relaxation allows all optional native addresses.
                unrestricted=min(job.cost(paid | set(words)) for words in combinations(set(range(len(children)))-paid,k))
                for depth in (1,2,3):
                    result,_=cone_bound(job,k,Fraction(27,4),prepaid=paid,depth=depth,rounds=7)
                    assert result<=unrestricted
                unit=job.denominator * job.nroots
                lower,cert=relax(job,chosen,k,Fraction(7,9),prepaid=paid,depth=2,rounds=5)
                assert lower<=Fraction(unrestricted,unit)
                assert verify(job,chosen,k,cert,prepaid=paid,depth=2)==lower
                price = Fraction(15, 4)
                if len(allowed) <= 12:
                    expected = min(job.cost(paid | set(words)) + price * t for t in range(len(allowed) + 1)
                                   for words in combinations(allowed, t))
                    lower, _ = bound(job, chosen, k, paid, eligible=allowed, price=price, rounds=9)
                    assert lower <= expected
                cases += 1
    print(cases, "per-word supports matched all true native paths and integral placement inequalities")


if __name__ == "__main__":
    check()
