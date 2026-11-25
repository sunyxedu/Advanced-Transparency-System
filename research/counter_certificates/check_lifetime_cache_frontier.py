"""Independently enumerate small native cache and snapshot schedules, including variable date budgets."""

from itertools import combinations, combinations_with_replacement, product
from random import Random

from lifetime_cache_frontier import cache_certificate, hit_count, minimum_cache, missing_counts, snapshot_cache, snapshot_calendar


def subsets(n):
    return [set(c) for size in range(n + 1) for c in combinations(range(n), size)]


def check_cache(periods, budgets):
    epochs = len(budgets)
    rows = [set(i for i, (a, b) in enumerate(periods) if a <= t <= b) for t in range(epochs)]
    kept = minimum_cache(periods, budgets)
    actual = {i for i, present in enumerate(kept) if present}
    loads = [len(row - actual) for row in rows]
    assert loads == missing_counts(periods, kept, epochs)
    assert all(load <= budget for load, budget in zip(loads, budgets, strict=True))
    brute = next(s for s in subsets(len(periods)) if all(len(r - s) <= b for r, b in zip(rows, budgets, strict=True)))
    lower, dates = cache_certificate(periods, budgets)
    witness = set().union(*(rows[t] for t in dates))
    assert len(witness) == hit_count(periods, dates)
    assert len(brute) == len(actual) == lower == len(witness) - sum(budgets[t] for t in dates)
    cost, selected = snapshot_cache(periods, budgets)
    weights = [i*i+3 for i in range(len(periods))]
    candidates = []
    for dates in subsets(epochs):
        union = set().union(*(rows[t] for t in dates))
        if all(len(r - union) <= b for r, b in zip(rows, budgets, strict=True)):
            candidates.append((len(union), -sum(weights[i] for i in union)))
    bank = set().union(*(rows[t] for t in selected))
    assert all(len(r - bank) <= b for r, b in zip(rows, budgets, strict=True))
    assert len(actual) <= cost == len(bank) == min(candidates)[0]
    priced, selected = snapshot_cache(periods,budgets,tie_weights=weights)
    bank = set().union(*(rows[t] for t in selected))
    assert all(len(r-bank)<=b for r,b in zip(rows,budgets))
    assert (priced,-sum(weights[i] for i in bank))==min(candidates)
    return 1


def check_dates(periods, fees, windows, weights):
    choices = [d for d in subsets(len(fees)) if all(any(a <= t <= b for t in d) for a, b in windows)]
    def price(dates):
        return sum(fees[t] for t in dates) + sum(w for (a, b), w in zip(periods, weights, strict=True)
                                              if any(a <= t <= b for t in dates))
    optimum, dates = snapshot_calendar(periods, fees, windows, weights)
    assert set(dates) in choices and dates == sorted(set(dates))
    assert optimum == price(dates) == min(map(price, choices))
    return 1


def run():
    archives = calendars = 0
    for epochs in range(4):
        domain = [(a, b) for a in range(epochs) for b in range(a, epochs)]
        for n in range(5):
            for periods in combinations_with_replacement(domain, n):
                for budgets in product(range(3), repeat=epochs):
                    archives += check_cache(periods, budgets)
    rng = Random(7601)
    for epochs in range(1, 10):
        def interval():
            a = rng.randrange(epochs)
            return a, rng.randrange(a, epochs)
        for _ in range(75):
            periods = [interval() for _ in range(rng.randrange(11))]
            budgets = [rng.randrange(8) for _ in range(epochs)]
            archives += check_cache(periods, budgets)
            fees = [rng.randrange(9) for _ in range(epochs)]
            weights = [rng.randrange(11) for _ in periods]
            windows = [interval() for _ in range(rng.randrange(epochs + 3))]
            calendars += check_dates(periods, fees, windows, weights)
            calendars += check_dates(periods, fees, windows, [1] * len(periods))
    print(archives, "certified minimum caches and", calendars, "minimum weighted snapshot calendars")


if __name__ == "__main__":
    run()
