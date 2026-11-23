"""Independent small-oracle and bit-reversal checks for temporal subtree certification."""

import argparse
from fractions import Fraction
from itertools import combinations, product
import json
from pathlib import Path
from random import Random

from temporal_subroot_catalogue import History, regular, renewals, retired_cover


OUT = Path("tmp/temporal-subroot-catalogue-2026-11-23")


def powerset(values):
    values = tuple(values)
    for count in range(len(values) + 1):
        yield from combinations(values, count)


def check_renewals():
    rng = Random(7159)
    count = 0
    for end in range(1, 9):
        for closed in (False, True):
            for _ in range(120):
                demands = [(t, rng.randrange(t + 1), rng.randrange(t, end + 1))
                           for t in range(end) if rng.randrange(3)]
                actual = renewals(0, end if closed else None, demands)
                free = {0, end} if closed else {0}
                def feasible(selected):
                    active = free.union(selected)
                    return all(any(t - replay <= s <= deadline for s in active) for t, replay, deadline in demands)
                best = next(part for part in powerset(set(range(end + 1)) - free) if feasible(part))
                assert feasible(actual) and len(best) == len(actual)
                count += 1
    return count


def minimum_cover(pairs, masks, prices):
    """Enumerate all accumulated target masks and return an exact nonnegative-weight cover."""
    dp = {0: 0}
    for mask, price in zip(masks, prices, strict=True):
        if price is None or not mask:
            continue
        for existing, old in list(dp.items()):
            after = existing | mask
            candidate = old + price
            if after not in dp or candidate < dp[after]:
                dp[after] = candidate
    return dp.get((1 << len(pairs)) - 1)


def version_masks(h, pairs):
    masks = [0] * len(h.terms)
    for i, (t, key) in enumerate(pairs):
        site = h.width + key
        while site:
            masks[h.term(t, site)] |= 1 << i
            site //= 2
    return masks


def check_closed():
    rng = Random(59471)
    count = 0
    for width in (1, 2, 4):
        for _ in range(120):
            updates = [[i for i in range(width) if rng.randrange(3) == 0] for _ in range(3)]
            h = History(width, updates)
            dates = [t for t in range(h.horizon + 1) if rng.randrange(3)]
            keys = [i for i in range(width) if rng.randrange(3)]
            prices = [rng.choice([0, 1, 3, 5, None]) for _ in h.terms]
            pairs = list(product(dates, keys))
            masks = version_masks(h, pairs)
            exact = minimum_cover(pairs, masks, prices)
            cut = retired_cover(h, dates, keys, lambda v, _: prices[v])
            assert exact == (None if cut is None else cut[0])
            if cut is not None:
                covered = 0
                for v in cut[1]:
                    covered |= masks[v]
                assert covered == (1 << len(pairs)) - 1
            count += 1
    # A varying roster cannot silently be replaced by a Cartesian product of dates and keys.
    h = History(2, [[0, 1]])
    diagonal = [(0, 0), (1, 1)]
    prices = [5] * len(h.terms)
    for t, k in diagonal:
        prices[h.term(t, 2 + k)] = 0
    assert minimum_cover(diagonal, version_masks(h, diagonal), prices) == 0
    assert retired_cover(h, [0, 1], [0, 1], lambda v, _: prices[v])[0] == 10
    return count


def reverse(i, bits):
    return int(format(i, "0" + str(bits) + "b")[::-1], 2)


def valid(h, leases, replay, delay):
    for t in range(h.horizon + 1):
        covered = 0
        for date, site in leases:
            if t - replay <= date <= t + delay:
                lo, hi = h.interval(site)
                covered |= ((1 << (hi - lo)) - 1) << lo
        if covered != (1 << h.width) - 1:
            return False
    return True


def tiny_asynchronous():
    """Enumerate asynchronous menus; computed hashes are the shared dependency union, not per-licence sums."""
    summaries = []
    for updates in product(range(2), repeat=3):
        h = History(2, [[k] for k in updates])
        options = list(product(range(h.horizon + 1), range(1, 2 * h.width)))
        for replay, delay in [(0, 0), (1, 0), (0, 1)]:
            frontier = {}
            for selected in powerset(options):
                if valid(h, selected, replay, delay):
                    p = h.price(selected)
                    front = len(selected)
                    frontier[front] = min(frontier.get(front, p["joins"]), p["joins"])
            summary = {}
            for leases, joins in sorted(frontier.items()):
                if not summary or joins < min(summary.values()):
                    summary[leases] = joins
            summaries.append([updates, replay, delay, summary])
    return summaries


def bounded_charge(h, leases, replay, delay, max_size):
    """Check the geometric charging argument against the actual terms and date windows, using rational arithmetic."""
    materialized = h.closure(h.term(date, site) for date, site in leases)
    span = replay + delay + 1
    full, paid = 0, 0
    charges = [Fraction(0) for _ in leases]
    for idx, term in enumerate(h.terms):
        lo, hi = h.interval(term.site)
        size = hi - lo
        if not 2 <= size <= max_size:
            continue
        end = h.end[idx]
        if end - term.birth != h.width // size:
            continue
        full += 1
        if idx in materialized:
            paid += 1
            continue
        first, stop = term.birth + replay, end - delay
        points = size * (stop - first)
        covered = 0
        for i, (date, site) in enumerate(leases):
            a, b = h.interval(site)
            if not (lo <= a and b <= hi and b - a < size):
                continue
            dates = max(0, min(stop, date + replay + 1) - max(first, date - delay))
            intersect = dates * (b - a)
            covered += intersect
            charges[i] += Fraction(intersect, points)
        assert covered >= points > 0
    upper = Fraction(2 * span * max_size, h.width)
    assert all(c <= upper for c in charges)
    assert full <= paid + sum(charges) <= paid + upper * len(leases)
    return full, paid, float(max(charges, default=0))


def bitreversal():
    rng = Random(5321)
    reports = []
    width = 64
    h = History(width, [[reverse(i % width, 6)] for i in range(4 * width)])
    for replay, delay in [(0, 0), (1, 2), (3, 4), (7, 8)]:
        span = replay + delay + 1
        for shards in (1, 4, 16, 64):
            ordinary = regular(h, replay, delay, shards)
            assert valid(h, ordinary, replay, delay)
            # A different layout at each actual issuance may use any assortment of disjoint subroots.
            mixed = []
            for t in sorted({date for date, _ in ordinary}):
                pending = [1]
                while pending:
                    site = pending.pop()
                    if site < width and rng.randrange(5) < 4:
                        pending.extend((2 * site, 2 * site + 1))
                    else:
                        mixed.append((t, site))
            assert valid(h, mixed, replay, delay)
            max_size = width // (2 * span)
            for leases in (ordinary, mixed):
                if max_size >= 2:
                    bounded_charge(h, leases, replay, delay, max_size)
            reports.append(dict(replay=replay, delay=delay, shards=shards, regular=h.price(ordinary),
                                adaptive_example=h.price(mixed)))
    return reports


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=OUT / "finite.json")
    args = parser.parse_args()
    result = dict(renewal_instances=check_renewals(), retrospective_cuts=check_closed(),
                  tiny_asynchronous=tiny_asynchronous(), bitreversal=bitreversal())
    args.out.parent.mkdir(exist_ok=True, parents=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n")
    print(result["renewal_instances"], result["retrospective_cuts"], len(result["tiny_asynchronous"]),
          len(result["bitreversal"]))
