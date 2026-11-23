"""Check half-heavy witnesses by enumerating the actual closed rank rectangles."""

from itertools import combinations, product
import json

from half_heavy_rectangle_witness import Family, budgeted_witness, shifted_windows


def trace(ranks, box):
    left, right, low, high = box
    assert 0 <= left <= right < len(ranks) and 0 <= low <= high < len(ranks)
    return sum(1 << x for x in range(left, right + 1) if low <= ranks[x] <= high)


def audit(family, half, deficit=0):
    n = len(family.ranks)
    assert sorted(family.ranks) == list(range(n))
    pivot = n // 2
    assert all(family.ranks[i - 1] > family.ranks[i] for i in range(1, n) if i != pivot)
    assert max(family.ranks[:pivot]) < min(family.ranks[pivot:])
    ranges = [trace(family.ranks, box) for box in family.boxes]
    assert ranges and all(r.bit_count() == 2 * half for r in ranges)
    largest = max(((a & b).bit_count() for a, b in combinations(ranges, 2)), default=0)
    assert largest < half - deficit
    return largest


def upper_catalogues(n, split, half, deficit):
    """Explicit upper-bound masks from short aligned intervals in either or both runs."""
    demand = half - deficit
    stride = deficit + 1
    mesh = max(1, half // 4)
    aligned = []
    choices = []
    for begin, stop in ((0, split), (split, n)):
        for x in range(begin, stop - demand + 1, stride):
            aligned.append(((1 << demand) - 1) << x)
        windows = [0]
        for x in range(begin, stop, mesh):
            for size in range(mesh, min(2 * half, stop - x) + 1, mesh):
                windows.append(((1 << size) - 1) << x)
        choices.append(windows)
    pairs = [left | right for left, right in product(*choices)
             if demand <= (left | right).bit_count() <= 2 * half]
    return aligned, pairs


def check_universal_uppers(n, split):
    ranks = tuple(range(split - 1, -1, -1)) + tuple(range(n - 1, split - 1, -1))
    square = [(a, b) for a in range(n) for b in range(a, n)]
    traces = {trace(ranks, (x, z, y, h)) for (x, z), (y, h) in product(square, repeat=2)}
    tested = 0
    for half in range(1, n // 2 + 1):
        rich = [mask for mask in traces if mask.bit_count() >= 2 * half]
        for deficit in range(half):
            for catalogue in upper_catalogues(n, split, half, deficit):
                for witness in catalogue:
                    points = [i for i in range(n) if witness & (1 << i)]
                    box = min(points), max(points), min(ranks[i] for i in points), max(ranks[i] for i in points)
                    assert trace(ranks, box) == witness
                assert all(any(w & query == w for w in catalogue) for query in rich)
                tested += len(rich)
    return tested


def main():
    base_cases = budgeted_cases = 0
    for clusters in range(1, 7):
        for half in range(1, 9):
            for deficit in range(half):
                family = shifted_windows(clusters, half, deficit)
                largest = audit(family, half, deficit)
                assert len(family.boxes) == clusters ** 2
                assert largest == (max(0, half - 1 - deficit) if clusters > 1 else 0)
                base_cases += 1
    for n in (2, 3, 8, 17, 48, 105, 215):
        for half in range(1, min(40, n // 2) + 1):
            for deficit in {0, half // 2, half - 1}:
                family = budgeted_witness(n, half, deficit)
                audit(family, half, deficit)
                assert len(family.ranks) == n
                # Exact arithmetic for lower bound (1/64) min(N/(d+1), (N/s)^2).
                stride = deficit + 1
                assert 64 * len(family.boxes) * stride * half ** 2 >= min(n * half ** 2, n ** 2 * stride)
                budgeted_cases += 1
    upper_cases = sum(check_universal_uppers(n, split) for n in range(2, 11) for split in range(n + 1))
    # Use a nontrivial mesh in addition to the exhaustive small boards.
    for split in (0, 2, 7, 10, 18):
        upper_cases += check_universal_uppers(18, split)

    examples = []
    for m, s, d in ((2, 2, 0), (8, 8, 0), (16, 16, 0), (12, 37, 2)):
        family = shifted_windows(m, s, d)
        largest = audit(family, s, d)
        examples.append(dict(n=len(family.ranks), half=s, demand=s-d, rectangles=len(family.boxes),
                             largest_pair_intersection=largest))
    sample = shifted_windows(3, 4)
    bad = Family(sample.ranks, (sample.boxes[0],) * 2)
    try:
        audit(bad, 4)
    except AssertionError:
        pass
    else:
        raise AssertionError("accepted repeated rectangle")
    print(json.dumps(dict(base_families=base_cases, fixed_budget_families=budgeted_cases,
                          full_query_catalogue_checks=upper_cases, examples=examples), indent=2))


if __name__ == '__main__':
    main()
