"""Combine the exact full and latest source-derived raw-frontier populations."""

from latest_native_window_sweep import latest_rates
from window_profile_sweep_full import compile_full_rates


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
