"""Check the forced forest baseline and exhibit genuinely disjoint historical two-parent conflicts."""

from itertools import combinations
from check_native_complete_block_cache import chronology
from native_forest_separator import shared_floor
from native_point_cache_gain import Jobs
from rank_page_cover import split_size


def check_minimum():
    count = 0
    for n in range(3, 15):
        dates = sorted({n, *range(3, n, 2)})
        children, roots, _ = chronology(dates)
        j = Jobs(children, roots, scale_points=True)
        for base in (set(), set(roots)):
            guard, lower, packing = shared_floor(j, base)
            def valid(kept):
                return all(v in kept or sum(p not in kept for p in parents) <= 1 for v, parents in enumerate(j.parents))
            assert valid(base | guard)
            assert len(set(v for triple in packing for v in triple)) == 3 * len(packing)
            candidates = set(guard)
            for v in guard:
                candidates.update(set(j.parents[v]) - base)
            optimum = next(k for k in range(len(guard) + 1)
                           if any(valid(base | set(words)) for words in combinations(candidates, k)))
            assert lower <= optimum <= len(guard) <= 3 * optimum
            count += 1
    return count


def present(n, first, size):
    start = 0
    while n > size:
        k = split_size(n)
        if first < start + k:
            n = k
        else:
            start += k
            n -= k
    return start == first and n == size


def packed(h, tiles):
    end = 1 << h
    width = 1 << (h.bit_length() - 2)
    heights = list(range(width.bit_length() - 2, -1, -2))
    offset = sum(1 << j for j in heights)
    disjoint = set()
    for t in range(end // (2 * width), end // (2 * width) + tiles):
        start = t * width
        date = start + offset
        for j in heights[:-1]:
            span = 1 << j
            suffix, child, above = (start, date - start), (start, span), (start, 2 * span)
            assert present(date, *suffix) and present(end, *above)
            assert split_size(suffix[1]) == span == split_size(above[1])
            assert start > 0 and suffix[1] & (suffix[1] - 1)
            assert all(w < (a + w + 1).bit_length() for a, w in (child, above))
            assert all(node not in disjoint for node in (suffix, child, above))
            disjoint.update((suffix, child, above))
            start += span
    return len(disjoint) // 3


if __name__ == "__main__":
    tested = check_minimum()
    trials = {h: packed(h, 128) for h in (16, 32, 64, 128, 256)}
    assert trials[256] > trials[16]
    print(tested, "enumerated storage floors;", trials, "historical conflict packing sizes")
