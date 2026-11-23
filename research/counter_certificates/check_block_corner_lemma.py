"""Audit an individual heavy rectangle's two dense LCA children, anchored bbox and strict block separation."""

from itertools import permutations, product
from random import Random


def inside(point, rect):
    x, y = point
    a, b, c, d = rect
    return a <= x <= b and c <= y <= d


def child(canonical, selected, axis):
    ordered = sorted(canonical, key=lambda p: p[axis])
    chosen = set(selected)
    while len(ordered) > 1:
        m = len(ordered) // 2
        left, right = ordered[:m], ordered[m:]
        na = sum(p in chosen for p in left)
        if na == 0:
            ordered = right
        elif na == len(chosen):
            ordered = left
        else:
            block, reverse = (left, True) if 2 * na >= len(chosen) else (right, False)
            return block, [p for p in block if p in chosen], reverse
    raise AssertionError("multi-point query failed to straddle its least common ancestor")


def witness(points, rect, w):
    active = [p for p in points if inside(p, rect)]
    assert len(active) >= 4 * w - 3
    if w == 1:
        x, y = active[0]
        return (x, x, y, y), (False, False)
    slab, chosen, from_right = child(points, active, 0)
    cell, chosen, from_above = child(slab, chosen, 1)
    assert len(chosen) >= w
    # Choose the actual input sweep threshold singled out by the query.
    # Its fixed opposite sides span the entire canonical cell, even when a tight bbox is smaller.
    xs = [x for x, _ in cell]
    ys = [y for _, y in cell]
    if from_right:
        xlo, xhi = min(x for x, _ in chosen), max(xs)
    else:
        xlo, xhi = min(xs), max(x for x, _ in chosen)
    yprefix = sorted(y for x, y in cell if xlo <= x <= xhi)
    ylo, yhi = (yprefix[-w], max(ys)) if from_above else (min(ys), yprefix[w - 1])
    saved = xlo, xhi, ylo, yhi
    assert rect[0] <= xlo <= xhi <= rect[1] and rect[2] <= ylo <= yhi <= rect[3]
    assert sum(inside(p, saved) for p in points) == w
    return saved, (from_right, from_above)


def every_small():
    cases = 0
    directions = set()
    for n in range(1, 8):
        intervals = [(a, b) for a in range(n) for b in range(a, n)]
        for perm in permutations(range(n)):
            points = list(enumerate(perm))
            for x, y in product(intervals, repeat=2):
                if min(x[1] - x[0], y[1] - y[0]) < 4:
                    continue
                rect = (*x, *y)
                if sum(inside(p, rect) for p in points) >= 5:
                    _, side = witness(points, rect, 2)
                    directions.add(side)
                    cases += 1
    return cases, directions


def larger():
    rng = Random(712412)
    cases = depth = 0
    directions = set()
    for _ in range(190):
        n = rng.randint(9, 121)
        perm = list(range(n))
        rng.shuffle(perm)
        points = list(enumerate(perm))
        for _ in range(40):
            x0, x1 = sorted(rng.sample(range(n), 2))
            y0, y1 = sorted(rng.sample(range(n), 2))
            rect = x0, x1, y0, y1
            total = sum(inside(p, rect) for p in points)
            if total:
                _, side = witness(points, rect, (total + 3) // 4)
                if total >= 5:
                    directions.add(side)
                cases += 1
        sizes = [rng.randint(5, 33) for _ in range(rng.randint(2, 8))]
        n = sum(sizes)
        for sign in (-1, 1):
            points, blocks, start = [], [], 0
            for size in sizes:
                coords = list(range(start, start + size))
                rng.shuffle(coords)
                points.extend((start + i, sign * v) for i, v in enumerate(coords))
                blocks.append((start, start + size - 1, min(sign * v for v in coords), max(sign * v for v in coords)))
                start += size
            w = (min(sizes) + 3) // 4
            tightened = [witness(points, b, w)[0] for b in blocks]
            assert all(a[1] < b[0] and (a[3] < b[2] if sign == 1 else b[3] < a[2])
                       for a, b in zip(tightened, tightened[1:]))
            depth += 1
    return cases, depth, directions


if __name__ == "__main__":
    import json
    count, chains, directions = larger()
    small, small_directions = every_small()
    assert len(directions | small_directions) == 4
    print(json.dumps(dict(all_small_heavy_boxes=small, larger_heavy_boxes=count,
                          exhibited_orientations=4, planted_strict_chains=chains)))
