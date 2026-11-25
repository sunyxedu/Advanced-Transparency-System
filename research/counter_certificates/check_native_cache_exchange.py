"""Price every possible native exchange directly and cross-check the comparable-pair formula."""

from random import Random
from check_native_complete_block_cache import chronology
from native_cache_exchange import best_swap, improve
from native_exchange_batches import improve_batch
from native_point_cache_gain import Jobs


def test():
    rng = Random(875723)
    cases = 0
    for n in range(4, 22):
        for dates in ([n], list(range(3, n + 1))):
            ch, roots, _ = chronology(dates)
            jobs = Jobs(ch, roots, weights=[rng.randint(1, 5) for _ in ch], scale_points=True)
            for _ in range(3):
                paid = {i for i in roots if rng.randrange(3)}
                eligible = {v for v in range(len(ch)) if rng.randrange(7) and v not in paid}
                kept = {v for v in eligible if rng.randrange(3) == 0}
                if not kept or not eligible - kept:
                    continue
                old = jobs.cost(kept | paid)
                all_pairs = {(p, u): old - jobs.cost(paid | ((kept - {p}) | {u}))
                             for p in kept for u in eligible - kept}
                value, pair, _ = best_swap(jobs, kept, paid, eligible)
                assert all_pairs[pair] == value == max(all_pairs.values())
                cost, selected, _ = improve(jobs, kept, paid, eligible)
                assert len(kept) == len(selected) and cost <= old
                assert best_swap(jobs, selected, paid, eligible)[0] <= 0
                other, recovered, _ = improve_batch(jobs, kept, paid, eligible, check=True)
                assert len(recovered) == len(kept) and other <= old
                cases += 1
    print(cases, "native best exchanges and terminal local optimality checks")


if __name__ == "__main__":
    test()
