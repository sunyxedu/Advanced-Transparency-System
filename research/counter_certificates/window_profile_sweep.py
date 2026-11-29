"""Combine the exact full and latest source-derived raw-frontier populations."""

from latest_native_window_sweep import latest_rates
from window_profile_sweep_full import compile_full_rates
from window_profile_sweep_monotone import compile_monotone_rates


def compile_rates(plan, posts, full, latest, *, key_weights=None):
    if not latest:
        return compile_full_rates(plan, posts, full, key_weights=key_weights)
    if not full:
        return latest_rates(plan, posts, latest, key_weights=key_weights)
    rates, meta = compile_full_rates(plan, posts, full, key_weights=key_weights)
    extra, last = latest_rates(plan, posts, latest, key_weights=key_weights)
    for i, value in enumerate(extra):
        rates[i] += value
    for i, value in enumerate(last["returned"]):
        meta["returned"][i] += value
    for metric in ("nonempty", "fixed_outer"):
        meta[metric] += last[metric]
    for metric in ("corrected_perfect", "ragged_parents"):
        meta[metric] = last[metric]
    return rates, meta


def compile_monotone_families(plan, posts, families, *, key_weights=None):
    """Accumulate independent monotone runs of (issue, lo, hi, latest, weight)."""
    result = [0] * len(plan.values)
    returned = [0] * plan.n
    nonempty = fixed_outer = 0
    for family in families:
        if not family:
            continue
        latest = family[0][3]
        if any(item[3] != latest for item in family):
            raise ValueError("a monotone family must have one window mode")
        schedule = [(e, lo, hi, weight) for e, lo, hi, _, weight in family]
        direct, meta = compile_monotone_rates(plan, posts, schedule, latest=latest, key_weights=key_weights)
        for u, weight in enumerate(direct):
            result[u] += weight
        for p, weight in enumerate(meta["returned"]):
            returned[p] += weight
        nonempty += meta["nonempty"]
        fixed_outer += meta["fixed_outer"]
    return result, dict(returned=returned, nonempty=nonempty, fixed_outer=fixed_outer)
