"""Compile complete historical literal searches with one selectable RAW, POST and map budget."""

from fractions import Fraction
from math import lcm

from native_consistency_cache import coded
from native_literal_distribution import routes
from native_point_cache_gain import native_graph
from native_selectable_posting import (PostingPlan, native_map_post_roots, selectable_jobs,
                                      target_posting_monotone, target_posting_rates)
from packed_digit_runs import require
from rank_page_cover import split_size
from window_profile_sweep import compile_monotone_families, compile_rates


def add_missing_terminals(children, roots, issue_rates, map_base, links, post, alphas, post_base):
    """A terminal is still read for a miss even when its own map leaf is retained."""
    live = [0] * len(children)
    entered = [0] * len(children)
    for r, rate in zip(roots, issue_rates, strict=True):
        if r >= 0:
            entered[r] += rate
            live[r] += rate
    missed = 0
    for v in reversed(range(len(children))):
        # Each time a parent was reached, this child was entered or was the
        # opaque sibling. map_base[v] sums all the latter events across parents.
        entered[v] -= map_base[v]
        require(entered[v] >= 0, "inconsistent literal routing and opaque map mass")
        if children[v]:
            for c in children[v]:
                live[c] += live[v]
                entered[c] += entered[v]
        else:
            node = links[v]
            key = post.keys[post.key_indices[node]]
            mass = entered[v] - live[v] * alphas[key]
            require(mass >= 0, "negative nonmatching literal terminal mass")
            post_base[node] += mass
            missed += mass
    return missed


def compile_literal_selectable(raw, native_map, posts, profiles, law, *, monotone=False):
    """Return (graph, layout, posting_plan, metrics) under unconditional exact literal rates.

    profiles is a flat sequence of (issue, lo, hi, latest, mass). With
    monotone=True it is a sequence of monotone single-mode families instead.
    For any selected address set S, the aggregate native SHA work is
    (metrics['fixed_numerator'] + graph.cost(S | metrics['prepaid'])) / graph.denominator.
    """
    families = [list(family) for family in profiles] if monotone else None
    rows = [q for family in families for q in family] if monotone else list(profiles)
    children, all_roots, _, ids = native_graph(native_map)
    require(len(all_roots) == len(raw.dates) + 1 and all_roots[0] == -1,
            "incompatible historical map and raw root calendars")
    blob = (native_map.source / "keys").read_bytes()
    key_order = []
    for at in native_map.key_offsets:
        size = int.from_bytes(blob[at:at + 2], "big")
        key_order.append(blob[at + 2:at + 2 + size])
    post = PostingPlan(raw.dates, posts, key_order=key_order)
    links = native_map_post_roots(post, native_map, ids)
    splits, names, counts = [], [], []
    for physical, node in zip(ids, links, strict=True):
        if node is None:
            splits.append(native_map.splits[native_map.site_of[physical]])
            names.append(None)
            counts.append(0)
        else:
            splits.append(-1)
            names.append(post.keys[post.key_indices[node]])
            counts.append(post.widths[node])
    rates = [0] * len(raw.dates)
    full, last = [], []
    for e, a, b, final, weight in rows:
        require(0 <= e < len(rates) and 0 <= a <= b <= raw.dates[e] and type(final) is bool
                and isinstance(weight, (int, Fraction)) and weight >= 0, "invalid joint literal profile")
        rates[e] += weight
        (last if final else full).append((e, a, b, weight))
    # The fixed-grain root statistics from routes are discarded; map_base
    # and literal reach are independent of every cache choice.
    routing = routes(children, all_roots[1:], splits, names, counts, rates, law, 1)
    alphas = routing["key_weights"]
    named = {k: seq for k, seq in posts.items() if alphas.get(k, 0)}
    if monotone:
        raw_base, stats = compile_monotone_families(raw, named, families, key_weights=alphas)
        post_base = target_posting_monotone(post, families, key_weights=alphas)
    else:
        raw_base, stats = compile_rates(raw, named, full, last, key_weights=alphas)
        post_base = target_posting_rates(post, rows, key_weights=alphas)
    map_base = routing["map_base"]
    missed = add_missing_terminals(children, all_roots[1:], rates, map_base, links, post, alphas, post_base)
    require(missed == routing["negative_terminal_mass"], "two literal terminal integrations disagree")
    raw_children = []
    for e, a, width in zip(raw.birth, raw._first, raw._size, strict=True):
        if width == 1:
            raw_children.append(())
        else:
            k = split_size(width)
            raw_children.append((coded(raw, e, a, k), coded(raw, e, a + k, width - k)))
    denom = stats["fixed_outer"].denominator
    for coefficients in (raw_base, post_base, map_base):
        for weight in coefficients:
            denom = lcm(denom, weight.denominator)
    def integer(weight):
        return weight.numerator * (denom // weight.denominator)
    graph, layout = selectable_jobs(raw_children, list(map(integer, raw_base)), post,
                                    list(map(integer, post_base)), children, list(map(integer, map_base)), links,
                                    denominator=denom, nroots=1)
    pins = {coded(raw, e, 0, n) for e, n in enumerate(raw.dates)}
    metrics = dict(fixed_numerator=integer(stats["fixed_outer"]), fixed_outer=stats["fixed_outer"],
                   prepaid=pins | {layout.dummy}, positive_mass=routing["positive_mass"],
                   negative_terminal_mass=missed, empty_map_mass=routing["empty_map_mass"],
                   returned=stats["returned"], nonempty_raw=stats["nonempty"],
                   map_proof_bytes=routing["map_proof_bytes"],
                   raw_sibling_bytes=32 * (sum(raw_base) - sum(stats["returned"])))
    return graph, layout, post, metrics
