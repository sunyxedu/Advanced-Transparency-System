"""Audit whole-bucket persistence, optional stale representatives, and the two-antichain Mnet bound."""

from bisect import bisect_right, insort
from itertools import combinations, permutations
from random import Random


def shifted_windows(order, width, minimum, refresh):
    """Exhaust all interval queries at each prefix; generate only windows touched by marked buckets."""
    n = len(order)
    cuts, live, saved = [], [[]], [()]
    candidates, seen = [], []
    steps = checks = 0
    complete_threshold = width + 4 * (minimum - 1) + ((width - 1) // minimum) * (refresh - 1)
    for y in order:
        j = bisect_right(cuts, y)
        insort(live[j], y)
        insort(seen, y)
        marked = []
        if len(live[j]) == 2 * minimum:
            a, b = live[j][:minimum], live[j][minimum:]
            cuts.insert(j, b[0])
            live[j:j + 1] = [a, b]
            saved[j:j + 1] = [tuple(a), tuple(b)]
            marked = [j, j + 1]
        elif (not saved[j] and len(live[j]) == minimum
              or saved[j] and len(live[j]) - len(saved[j]) >= refresh):
            saved[j] = tuple(live[j])
            marked = [j]
        steps += bool(marked)
        # Deliberately enumerate all L,R and characterize the narrow set the update rule can emit.
        emitted = set()
        for left in range(len(live)):
            mass = 0
            for right in range(left, len(live)):
                mass += len(saved[right])
                if mass >= width:
                    if any(left <= b <= right for b in marked):
                        low = saved[left][0]
                        high = saved[right][-1]
                        assert sum(low <= v <= high for v in seen) >= width
                        emitted.add((low, high))
                    break
        assert len(emitted) <= len(marked) * (1 + (width - 1) // minimum)
        candidates.extend(emitted)
        # best[low] is the smallest possible upper y with a saved lower y at least low.
        best = [n + 1] * (n + 1)
        for low, high in candidates:
            best[low] = min(best[low], high)
        for i in reversed(range(n)):
            best[i] = min(best[i], best[i + 1])
        for left in range(len(live)):
            mass = 0
            for right in range(left, len(live)):
                mass += len(saved[right])
                if mass >= width:
                    assert best[live[left][0]] <= live[right][-1]
                    break
        for i in range(len(seen) - complete_threshold + 1):
            assert best[seen[i]] <= seen[i + complete_threshold - 1]
            checks += 1
    assert steps <= 1 + n // minimum + n // refresh
    return checks


def clusters():
    rectangles = intersections = 0
    for m in range(1, 9):
        for h in range(1, 6):
            points = []
            for g in range(2 * m):
                ygroup = m - 1 - g if g < m else 3 * m - 1 - g
                points.extend((g * h + d, ygroup * h + (g + d) % h) for d in range(h))
            rows = []
            for i in range(m):
                for j in range(m, 2 * m):
                    query = {a for a, (x, y) in enumerate(points)
                             if i * h <= x < (j + 1) * h and (m - 1 - i) * h <= y < (3 * m - j) * h}
                    expect = {*range(i * h, (i + 1) * h), *range(j * h, (j + 1) * h)}
                    assert query == expect and len(query) == 2 * h
                    rows.append(query)
                    rectangles += 1
            for a, b in combinations(rows, 2):
                assert len(a & b) <= h
                intersections += 1
    return rectangles, intersections


def exact_half():
    rectangles = intersections = 0
    for m in range(1, 10):
        for h in range(1, 10):
            width = h + m - 1
            points = [(g * width + d, ((m - 1 - g) if g < m else (3 * m - 1 - g)) * width + width - 1 - d)
                      for g in range(2 * m) for d in range(width)]
            assert len({x for x, y in points}) == len({y for x, y in points}) == len(points)
            ranges = []
            for i in range(m):
                for j in range(m):
                    low_start = i * width + j
                    high_start = (m + j) * width + i
                    lo_y = points[low_start + h - 1][1]
                    hi_y = points[high_start][1]
                    box = {x for x, y in points if low_start <= x < high_start + h and lo_y <= y <= hi_y}
                    assert box == {*range(low_start, low_start + h), *range(high_start, high_start + h)}
                    ranges.append(box)
                    rectangles += 1
            for left, right in combinations(ranges, 2):
                assert len(left & right) < h
                intersections += 1
    return rectangles, intersections


def all_prefixes():
    tapes = queries = 0
    for n in range(1, 8):
        for order in permutations(range(n)):
            for width, minimum, refresh in [(2, 1, 1), (3, 2, 1), (3, 2, 2)]:
                queries += shifted_windows(order, width, minimum, refresh)
                tapes += 1
    rng = Random(87911)
    for _ in range(600):
        n = rng.randint(25, 100)
        order = list(range(n))
        rng.shuffle(order)
        minimum = rng.randint(2, 7)
        queries += shifted_windows(order, rng.randint(minimum, 4 * minimum), minimum,
                                   rng.randint(1, minimum))
        tapes += 1
    return tapes, queries


if __name__ == "__main__":
    import json
    rectangles, intersections = clusters()
    half_rectangles, half_intersections = exact_half()
    tapes, queries = all_prefixes()
    print(json.dumps(dict(permutation_and_bucket_cases=tapes, passing_heavy_y_windows=queries,
                          cluster_rectangles=rectangles, checked_pair_intersections=intersections,
                          exact_half_rectangles=half_rectangles, strict_half_intersections=half_intersections)))
