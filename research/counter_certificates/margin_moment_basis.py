"""Exactly reuse independently authenticated linear moments when pricing original native reference openings."""

from collections import Counter
from bisect import bisect_left
from fractions import Fraction
from hashlib import sha256
from io import BytesIO
from itertools import combinations
from math import lcm

import external_prefix_caps as caps
from margin_components import RangeGraph
from margin_native_moment import Weights, native_moment, pack_moment, read_frontier
from packed_digit_runs import require
from rank_integer_flow import SparseClosure


def single(intervals, beta, prior):
    """Minimum native bytes for beta - t*prior. Each nontrivial interval permits at most one useful slope."""
    n = len(beta)
    require(n == len(prior) and all(type(v) is int for v in (*beta, *prior)), "invalid prior moment")
    conflict = object()
    events = [None] * n
    for p in range(1, n):
        db = beta[p] - beta[p - 1]
        dh = prior[p] - prior[p - 1]
        if dh:
            events[p] = Fraction(db, dh)
        elif db:
            events[p] = conflict
    next_event = [n] * (n + 1)
    different = [n] * (n + 1)
    for p in reversed(range(n)):
        after = next_event[p + 1]
        if events[p] is None:
            next_event[p] = after
        else:
            next_event[p] = p
            different[p] = different[after] if after < n and events[after] == events[p] else after
    optional = Counter()
    permanent = 0
    for (a, b), price in intervals.items():
        require(0 <= a < b <= n and price >= 0, "incorrect native interval")
        first = next_event[a + 1]
        if first >= b:
            continue
        if events[first] is conflict or different[first] < b:
            permanent += price
        else:
            optional[events[first]] += price
    best = min(optional, key=lambda v: (-optional[v], abs(v), v)) if optional else Fraction(0)
    return permanent + sum(optional.values()) - optional[best], best


def eliminate(rows, k):
    """One exact solution for independent equations, with all free coefficients set to zero."""
    basis = {}
    for row in rows:
        x = list(map(Fraction, row))
        for pivot, vector in sorted(basis.items()):
            if x[pivot]:
                z = x[pivot]
                x = [a - z * b for a, b in zip(x, vector, strict=True)]
        pivot = next((j for j in range(k) if x[j]), None)
        if pivot is None:
            return None
        z = x[pivot]
        basis[pivot] = [a / z for a in x]
    answer = [Fraction(0)] * k
    for pivot, vector in sorted(basis.items(), reverse=True):
        answer[pivot] = vector[-1] - sum(v * a for v, a in zip(vector[pivot + 1:k], answer[pivot + 1:]))
    return tuple(answer)


def scaled(beta, priors, coefficients):
    require(len(priors) == len(coefficients) and all(len(h) == len(beta) for h in priors),
            "wrong weighted prior dimension")
    rationals = [Fraction(t) for t in coefficients]
    den = lcm(*(t.denominator for t in rationals))
    nums = [int(den * t) for t in rationals]
    channel = [den * b - sum(a * h[i] for a, h in zip(nums, priors)) for i, b in enumerate(beta)]
    return den, nums, channel


def price(intervals, coefficients):
    changes = [0]
    for x, y in zip(coefficients, coefficients[1:]):
        changes.append(changes[-1] + (x != y))
    return sum(w for (a, b), w in intervals.items() if changes[b - 1] != changes[a])


def small_dimension(intervals, beta, priors):
    """Enumerate at most k independent adjacent-difference equations for a fixed dimension k."""
    k = len(priors)
    require(all(len(h) == len(beta) for h in priors), "wrong independent moment extent")
    equations = set()
    covered = [0] * (len(beta) + 1)
    for (a, b), w in intervals.items():
        if w and a + 1 < b:
            covered[a + 1] += 1
            covered[b] -= 1
    live = 0
    for p in range(1, len(beta)):
        live += covered[p]
        if not live:
            continue
        coeff = tuple(h[p] - h[p - 1] for h in priors)
        if any(coeff):
            full = (*coeff, beta[p] - beta[p - 1])
            first = next(t for t in coeff if t)
            equations.add(tuple(Fraction(v, first) for v in full))
    best = (price(intervals, beta), (Fraction(0),) * k)
    tried = 1
    for size in range(1, min(k, len(equations)) + 1):
        for choice in combinations(sorted(equations), size):
            solution = eliminate(choice, k)
            if solution is None:
                continue
            candidate = price(intervals, scaled(beta, priors, solution)[2])
            tried += 1
            if candidate < best[0]:
                best = candidate, solution
    return (*best, tried)


def open_score(planner, beta, priors, coefficients):
    return pack_moment(planner.roots, planner.base, scaled(beta, priors, coefficients)[2])


def check_score(refs, base, beta, priors, prior_moments, coefficients, packets):
    """The caller authenticates each exact prior coefficient vector, its value and the same source scope."""
    require(len(prior_moments) == len(priors) and all(type(v) is int for v in prior_moments),
            "unbound prior moment value")
    den, nums, weights = scaled(beta, priors, coefficients)
    total = native_moment(refs, base, weights, packets) + sum(a * v for a, v in zip(nums, prior_moments))
    result, remainder = divmod(total, den)
    require(not remainder, "inconsistent prior source or arithmetic")
    return result


def prior_claim(scope, h, total):
    require(type(scope) is bytes and len(scope) == 32 and type(total) is int, "invalid confirmed prior scalar")
    return caps.encode([b"MWprior1", scope, len(h), sha256(caps.encode(h)).digest(), total])


def encode(coefficients, packs):
    ordered = sorted(packs, key=lambda r: (r.first, r.last, r.count, r.root))
    return caps.encode([b"MWlinear", [[Fraction(t).numerator, Fraction(t).denominator] for t in coefficients],
                        b"".join(packs[r] for r in ordered)])


def read(scope, refs, base, beta, priors, held, claims, wire):
    """The caller holds SHA-256 pins of prior statements registered through an independent verified source."""
    tag, encoded, payload = caps.decode(wire)
    require(tag == b"MWlinear" and len(encoded) == len(priors) == len(held) == len(claims)
            and type(payload) is bytes, "invalid prior-scalar envelope")
    vals, ratios = [], []
    for h, pin, raw, frac in zip(priors, held, claims, encoded, strict=True):
        require(sha256(raw).digest() == pin, "unregistered prior scalar")
        head, ctx, size, pattern, total = caps.decode(raw)
        require(head == b"MWprior1" and ctx == scope and size == len(h) and type(total) is int
                and pattern == sha256(caps.encode(h)).digest(), "different previous scalar scope or coefficients")
        a, d = frac
        require(type(a) is int and type(d) is int and d > 0, "invalid exact coefficient")
        t = Fraction(a, d)
        require(t.denominator == d, "noncanonical exact coefficient")
        vals.append(total)
        ratios.append(t)
    den, nums, weights = scaled(beta, priors, ratios)
    w = Weights(base, weights)
    total = sum(a * x for a, x in zip(nums, vals))
    multiplicity = Counter(refs.values())
    stream = BytesIO(payload)
    for r in sorted(multiplicity, key=lambda v: (v.first, v.last, v.count, v.root)):
        value = w.score(r)
        if value is None:
            resolved = [w.score(child) for child in read_frontier(r, stream)]
            require(all(z is not None for z in resolved), "unresolved native scalar")
            value = sum(resolved)
        total += multiplicity[r] * value
    result, remainder = divmod(total, den)
    require(not remainder and not stream.read(1), "nonintegral result or surplus prior-scalar opening")
    return result


def time_coverage(intervals, beta, model, options):
    edges = [p for p in range(1, len(beta)) if beta[p] != beta[p - 1]]
    leaves = []
    for p in edges:
        if p in options:
            leaves.append(options[p])
        else:
            v = model.node(0)
            leaves.append(v)
            model.fixed.append((v, False))
    spans = RangeGraph(len(edges), lambda: model.node(0), lambda a, b: model.arcs.append((a, b)), leaves)
    ordinary = 0
    for (a, b), w in intervals.items():
        i, j = bisect_left(edges, a + 1), bisect_left(edges, b)
        if i != j:
            ordinary += w
            spans.attach(model.node(-w), i, j)
    net, chosen = model.solve(())
    bought = {p: beta[p - 1] - beta[p] for p, v in options.items() if chosen[v]}
    offset = sum(bought.values())
    channel = []
    for i, v in enumerate(beta):
        offset -= bought.get(i, 0)
        channel.append(v - offset)
    return net + ordinary, bought, channel


def chronological(intervals, beta, prices):
    """Minimum native bytes plus independently priced prefix totals with public, chronological cut coordinates."""
    require(all(type(p) is int and 0 < p < len(beta) and type(t) is int and t >= 0 for p, t in prices.items()),
            "invalid price or time boundary")
    model = SparseClosure()
    options = {p: model.node(w) for p, w in prices.items() if beta[p - 1] != beta[p]}
    cost, bought, channel = time_coverage(intervals, beta, model, options)
    native = price(intervals, channel)
    require(native + sum(prices[p] for p in bought) == cost, "unreconstructed prefix moment cut")
    return native, bought, channel
