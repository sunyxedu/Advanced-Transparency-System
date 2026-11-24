"""Enumerate the extreme supported raw/native byte pairs, using the exact single-view purchase cut."""

from math import gcd

from packed_digit_runs import require
from purchased_view_cut import solve


def supported(cover, required, terms):
    """Return a representative positive integer weight pair per strict lower-hull vertex."""
    candidates = {}
    calls = 0
    def oracle(rw, nw):
        nonlocal calls
        common = gcd(rw, nw)
        rw, nw = rw // common, nw // common
        plan = solve(cover, required, terms, raw_weight=rw, native_weight=nw)
        calls += 1
        point = len(plan.raw), len(plan.native)
        candidates.setdefault(point, (rw, nw))
        return point

    native_limit = 0
    if terms is not None:
        # Mandatory native openings normally work with just the output rows. A general expression
        # can force another raw dependency, in which case its explicit syntax still bounds the price.
        try:
            native_limit = len(terms.fixed(required)[0]) - len(terms.fixed(range(cover.root.end))[0])
        except ValueError:
            native_limit = sum(len(v.opaque or b'') + len(v.prefix or b'') for v in terms.tree.nodes)
    left = oracle(1 + native_limit, 1)
    right = oracle(1, 1 + cover.root.all_cost - left[0])
    work = [(left, right)] if left != right else []
    while work:
        a, b = work.pop()
        rw, nw = a[1] - b[1], b[0] - a[0]
        require(min(rw, nw) > 0, 'dominated bytes on the price frontier')
        c = oracle(rw, nw)
        if rw * c[0] + nw * c[1] < rw * a[0] + nw * a[1]:
            require(a[0] < c[0] < b[0], 'supporting line missed its bracketing interval')
            work.extend(((a, c), (c, b)))
    # A solver may choose a non-extreme point exactly tied on a support line.
    vertices = []
    for c in sorted(candidates):
        while len(vertices) >= 2:
            a, b = vertices[-2:]
            if (b[0] - a[0]) * (c[1] - b[1]) > (b[1] - a[1]) * (c[0] - b[0]):
                break
            vertices.pop()
        vertices.append(c)
    return {p: candidates[p] for p in vertices}, calls
