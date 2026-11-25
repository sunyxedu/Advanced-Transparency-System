"""Certify all old-map word placements using one main native occurrence and bounded copies of shared edges."""

from fractions import Fraction
from math import isqrt

from native_block_price import priced
from native_cone_storage import apportion
from native_fringe_price_split import project
from native_point_cache_gain import Jobs
from packed_digit_runs import require


def expand(jobs, selected, paid, depth, probability_scale, grid, units):
    need, _ = jobs.factors(paid | selected)
    cold_need, cold_work = jobs.factors(paid)
    primary = []
    for parents in jobs.parents:
        live = [v for v in parents if v not in paid]
        primary.append(max(live, key=lambda v: (need[v] if v not in selected else 0, cold_need[v], -v)) if live else -1)
    children, weights, direct, labels = [], [], [], []
    groups = [[] for _ in jobs.child]
    main = [-1] * len(jobs.child)
    shared_edges = 0

    def add(node, kids, rate):
        kids = [c for c in kids if c >= 0]
        if len(kids) == 1:
            kids.append(add(-1, [], 0))
        i = len(children)
        children.append(tuple(kids))
        weights.append(jobs.weights[node] if node >= 0 else 0)
        direct.append(rate)
        labels.append(node)
        if node >= 0:
            groups[node].append(i)
        return i

    def copy_subtree(v, levels):
        if v in paid or not levels:
            return -1
        return add(v, [copy_subtree(c, levels - 1) for c in jobs.child[v]], 0)

    residual = 0
    for v, successors in enumerate(jobs.child):
        if v in paid:
            continue
        kids = []
        for c in successors:
            if c in paid:
                continue
            if primary[c] == v:
                kids.append(main[c])
            else:
                shared_edges += 1
                kids.append(copy_subtree(c, depth))
        rate, loss = divmod(jobs.base[v] * probability_scale, units)
        residual += loss * cold_work[v]
        main[v] = add(v, kids, rate * grid)
    forest = Jobs(children, [], weights=weights, scale_points=True)
    forest.base = direct
    require(all(len(p) <= 1 for p in forest.parents), "a supposedly duplicated native vertex still has multiple parents")
    parent = [p[0] if p else -1 for p in forest.parents]
    roots = [i for i, v in enumerate(parent) if v < 0]
    potential = direct.copy()
    for v in reversed(range(len(parent))):
        if parent[v] >= 0:
            potential[v] += potential[parent[v]]
    compiled = [True] * len(parent), parent, roots, potential, 0
    return forest, compiled, labels, groups, shared_edges, Fraction(residual, units * probability_scale)


def relax(jobs, selected, budget, quote, *, prepaid=(), depth=2, rounds=32, probability_scale=1 << 50, grid=256):
    paid, chosen = set(prepaid), set(selected)
    units = jobs.denominator * jobs.nroots
    require(paid.isdisjoint(chosen) and len(chosen) <= budget and
            depth >= 0 and rounds > 0 and probability_scale > 0 and grid > 0 and units > 0, "invalid priced forest")
    denominator = probability_scale * grid
    price = int(Fraction(quote) * denominator)
    require(price > 0, "the normalized price must occupy a positive grid unit")
    graph, compiled, labels, groups, extra, loss = expand(jobs, chosen, paid, depth, probability_scale, grid, units)
    translated = {v for v, original in enumerate(labels) if original in chosen}
    expected = Fraction(jobs.cost(chosen | paid), units)
    scaled_expected = (expected.numerator * denominator + expected.denominator - 1) // expected.denominator
    require(graph.cost(translated) <= scaled_expected, "copying words made the original feasible archive more expensive")
    demand, _ = graph.factors(translated)
    tariffs = [0] * len(labels)
    changing = []
    for group in groups:
        if not group:
            continue
        if len(group) == 1:
            tariffs[group[0]] = price
        else:
            changing.append(group)
            for i, fee in zip(group, apportion(price, [demand[v] for v in group]), strict=True):
                tariffs[i] = fee
    highest, best_value, best_tariffs = None, None, None
    progression = []
    for iteration in range(rounds):
        cost, bought, _ = priced(graph, 0, compiled=compiled, tariffs=tariffs)
        objective = cost + sum(tariffs[v] for v in bought)
        lower = objective - price * budget
        require(lower <= scaled_expected, "independent copies exceeded a permitted native placement")
        if highest is None or lower > highest:
            highest, best_value = lower, objective
            best_tariffs = [[tariffs[v] for v in group] for group in changing]
        active = []
        norm = 0
        for group in changing:
            flags = [v in bought for v in group]
            count = sum(flags)
            if 0 < count < len(group):
                norm += (count * (len(group) - count) + len(group) - 1) // len(group)
                active.append((group, flags))
        progression.append((lower, len(active)))
        if not active:
            break
        step = max(1, min(2 * price // (1 + isqrt(iteration + 1)), (scaled_expected - lower) // norm))
        for group, flags in active:
            updated = project([tariffs[i] + step * flag for i, flag in zip(group, flags, strict=True)], price)
            for i, q in zip(group, updated, strict=True):
                tariffs[i] = q
    return Fraction(highest, denominator), dict(tariffs=best_tariffs, price=price, denominator=denominator,
        rounded_demand_error=str(loss), exact_relaxed_priced=best_value, shared_edges=extra,
        physical=len(jobs.child), expanded=len(labels), repriced_words=len(changing), progression=progression)


def verify(jobs, selected, budget, certificate, *, prepaid=(), depth=2, probability_scale=1 << 50, grid=256):
    graph, compiled, labels, groups, _, _ = expand(jobs, set(selected), set(prepaid), depth,
        probability_scale, grid, jobs.denominator * jobs.nroots)
    tariffs = [0] * len(labels)
    prices = iter(certificate["tariffs"])
    q = certificate["price"]
    for group in groups:
        if len(group) == 1:
            tariffs[group[0]] = q
        if len(group) > 1:
            split = next(prices)
            require(len(split) == len(group) and all(type(v) is int and v >= 0 for v in split) and sum(split) == q,
                    "invalid tariff for a shared original word")
            for i, value in zip(group, split, strict=True):
                tariffs[i] = value
    require(next(prices, None) is None, "extra native copy prices")
    work, saved, _ = priced(graph, 0, compiled=compiled, compact=False, tariffs=tariffs)
    value = work + sum(tariffs[i] for i in saved)
    require(q > 0 and value == certificate["exact_relaxed_priced"] and
            certificate["denominator"] == probability_scale * grid, "price lower bound failed exact explicit replay")
    return Fraction(value - q * budget, probability_scale * grid)
