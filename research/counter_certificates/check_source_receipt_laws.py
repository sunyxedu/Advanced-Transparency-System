"""Check static and sequential authenticated-code costs against exact small instances."""

from collections import Counter
from itertools import product
import json
from math import exp, expm1, log1p
from pathlib import Path


def contour(domain, cap, queried):
    active = {domain + row for row in queried}
    entered = set(active)
    frontier = set()
    while min(active) >= 2 * cap:
        frontier.update(node ^ 1 for node in active if node ^ 1 not in active)
        active = {node // 2 for node in active}
        entered.update(active)
    frontier.update(set(range(cap, 2 * cap)) - active)
    return entered, frontier, active


def curves(domain, cap, draws):
    denominator = domain ** draws
    weights = [0]
    for depth in range(1, domain.bit_length()):
        width = 1 << depth
        block = domain // width
        if width < cap:
            weight = 0
        elif width == cap:
            weight = (domain - block) ** draws
        else:
            weight = (domain - block) ** draws - (domain - 2 * block) ** draws
        weights.append(weight)
    return denominator, weights


def level_gains(weights, denominator, receipts):
    # Buying every digest on a level provides every ancestor for free.
    gain, choices = 0, [0]
    for depth, weight in enumerate(weights[1:], start=1):
        width = 1 << depth
        gain += receipts * width * weight
        choices.append(gain - width * denominator)
    return choices


def dynamic_gain(weights, denominator, receipts):
    available = receipts * weights[-1] - denominator
    optional = max(0, available)
    for weight in reversed(weights[1:-1]):
        available = receipts * weight + max(2 * available, 2 * optional - denominator)
        optional = max(available, 2 * optional)
    return 2 * optional


def arbitrary_placements(domain):
    # Catalog all purchased subsets, including asymmetric partial levels.
    height = domain.bit_length() - 1
    for purchased in range(1 << (2 * domain - 2)):
        known = purchased << 2
        for parent in range(domain - 1, 1, -1):
            if (known >> (2 * parent)) & 3 == 3:
                known |= 1 << parent
        counts = tuple(
            ((known >> (1 << depth)) & ((1 << (1 << depth)) - 1)).bit_count()
            for depth in range(1, height + 1)
        )
        yield purchased.bit_count(), counts


def static_instances():
    cases = 0
    for domain in (2, 4, 8):
        profiles = set(arbitrary_placements(domain))
        for cap in (1 << i for i in range(domain.bit_length())):
            for draws in (1, 2, 3):
                hits = Counter()
                for positions in product(range(domain), repeat=draws):
                    hits.update(contour(domain, cap, positions)[1])
                denominator, weights = curves(domain, cap, draws)
                assert all(hits[node] == weights[node.bit_length() - 1]
                           for node in range(2, 2 * domain))
                for receipts in (1, 2, 3, 4, 7, 11, 23):
                    brute = max(
                        receipts * sum(v * n for v, n in zip(weights[1:], counts, strict=True))
                        - price * denominator
                        for price, counts in profiles
                    )
                    assert brute == dynamic_gain(weights, denominator, receipts)
                    assert brute == max(level_gains(weights, denominator, receipts))
                    cases += 1
    return cases


def sequential_instances():
    cases = 0
    domain = 4
    subsets = [frozenset(i for i in range(domain) if mask & (1 << i))
               for mask in range(1, 1 << domain)]
    for cap in (1, 2, 4):
        cuts = {positions: contour(domain, cap, positions) for positions in subsets}
        for sequence in product(subsets, repeat=3):
            first = {}
            known = set()
            online = 0
            for t, group in enumerate(sequence):
                entered, opaque, _ = cuts[group]
                online += len(opaque - known)
                known.update(entered | opaque)
                for node in entered:
                    first.setdefault(node, t)
            union = frozenset.union(*sequence)
            _, joint, final_cap = cuts[union]
            first_cap = cuts[sequence[0]][2]
            forks = sum(2 * node in first and 2 * node + 1 in first
                        and first[2 * node] != first[2 * node + 1] for node in first)
            extra = online - len(joint)
            assert extra == forks + len(final_cap) - len(first_cap)
            assert 0 <= extra <= len(union) - len(sequence[0])
            cases += 1
    return cases


def stable_cost(width, cap, draws):
    if width < cap:
        return 0.
    empty = exp(draws * log1p(-1 / width))
    if width == cap or width == 2:
        return empty
    # Difference of the two miss probabilities without cancellation at high depth.
    return empty * -expm1(draws * log1p(-1 / (width - 1)))


def stock_horizons():
    cap, draws, domain = 32, 50, 1 << 20
    probabilities = [stable_cost(1 << d, cap, draws)
                     for d in range(1, domain.bit_length())]
    gains = [0.]
    for d, p in enumerate(probabilities, start=1):
        gains.append(gains[-1] + (1 << d) * p)
    rows = []
    for count in (1, 2, 5, 10, 25, 100, 500, 1_000, 10_000, 100_000):
        objectives = [count * gains[-1]] + [
            (1 << d) + count * (gains[-1] - paid)
            for d, paid in enumerate(gains[1:], start=1)
        ]
        depth = min(range(len(objectives)), key=objectives.__getitem__)
        rows.append(dict(receipts=count, width=(1 << depth) if depth else 0,
                         independent_hashes=count * gains[-1],
                         setup_plus_missing_hashes=objectives[depth]))
    return rows


if __name__ == "__main__":
    result = dict(static_conditions=static_instances(), receipt_sequences=sequential_instances(),
                  stock_code=stock_horizons())
    folder = Path(__file__).resolve().parents[2] / "tmp/stock-fri-source-2026-11-25"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "opening-costs.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))
