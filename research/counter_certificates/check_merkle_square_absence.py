"""Independent finite checks of Merkle² proof counts and checkpoint schedules."""

import argparse
from fractions import Fraction
from hashlib import shake_128
from itertools import combinations
import json
from pathlib import Path
from random import Random

from merkle_square_absence import (
    absence_hashes_at_cuts,
    distinct_peak_expectation,
    fixed_count_minimax,
    optimal_calendar,
    optimal_publication_cycle,
    published_sizes,
)


def prefix_opening(keys, query, bit):
    """Visit the compressed query path, adding one digest for each nonempty sibling."""
    if len(keys) == 1:
        return 1
    closer = [key for key in keys if (key ^ query) & (1 << bit) == 0]
    if not closer:
        return 1
    return int(len(closer) < len(keys)) + prefix_opening(closer, query, bit - 1)


def check_finite_populations():
    cases = 0
    for width in range(1, 5):
        for query in (0, (1 << width) - 1):
            alphabet = [key for key in range(1 << width) if key != query]
            for h in range(width):
                count = 0
                total = 0
                for keys in combinations(alphabet, 1 << h):
                    hashes = prefix_opening(keys, query, width - 1) + (2 if h else 0)
                    assert list(absence_hashes_at_cuts(keys, query))[-1] == hashes
                    total += hashes
                    count += 1
                assert Fraction(total, count) == distinct_peak_expectation(width, h)
                cases += count
    return cases


def minimax_prefixes(costs, gap):
    # Exhaust every possible previous checkpoint for each endpoint.
    optimum = [0]
    for cut in range(1, len(costs)):
        predecessor = min(optimum[max(0, cut - gap):cut])
        optimum.append(max(costs[cut], predecessor))
    return optimum


def check_calendars():
    cases = 0
    random = Random(29991)
    prices_to_check = [[1, 2, 3, 4, 5, 6, 7], [0] * 7, [8, 0, 16, 2, 1, 31, 2]]
    prices_to_check += [[random.randrange(20) for _ in range(7)] for _ in range(4)]
    prices_to_check.append([distinct_peak_expectation(8, h) for h in range(7)])
    for prices in prices_to_check:
        costs = [sum(p for h, p in enumerate(prices) if cut & (1 << h)) for cut in range(95)]
        for gap in range(1, len(costs) + 2):
            best = minimax_prefixes(costs, gap)
            period, offset = optimal_publication_cycle(gap, prices)
            assert 0 <= offset <= gap and period - offset <= gap
            periodic_max = 0
            for cut in range(len(costs)):
                if cut % period in (0, offset):
                    periodic_max = max(periodic_max, costs[cut])
                assert max(periodic_max, costs[cut]) == best[cut]
                price, blocks = optimal_calendar(cut, gap, prices)
                times = list(published_sizes(blocks))
                assert times[0] == 0 and times[-1] == cut
                assert all(0 < b - a <= gap for a, b in zip(times, times[1:]))
                assert price == max(costs[t] for t in times) == best[cut]
                cases += 1
    return cases


def check_input_dependent_prices():
    cases = 0
    random = Random(91031)
    for keys in ([1] * 119, list(range(1, 120)), [random.randrange(1, 256) for _ in range(119)]):
        costs = [0, *absence_hashes_at_cuts(keys, 0)]
        for gap in range(1, len(costs)):
            spacing = 1 << (gap.bit_length() - 1)
            best = minimax_prefixes(costs, gap)
            grid_max = 0
            for cut in range(1, len(costs)):
                if cut % spacing == 0:
                    grid_max = max(grid_max, costs[cut])
                grid_with_endpoint = max(grid_max, costs[cut])
                assert best[cut] <= grid_with_endpoint <= 2 * best[cut]
                if gap == spacing:
                    assert grid_with_endpoint == best[cut]
                cases += 1
    return cases


def check_publication_counts():
    cases = grid_cuts = 0
    assert fixed_count_minimax(0, 0) == 0
    for horizon in range(1, 13):
        height = horizon.bit_length()
        for prices in (list(range(1, height+1)), [0]*height, [3, 0, 7, 2][:height]):
            cost = [sum(p for bit, p in enumerate(prices) if cut & (1 << bit))
                    for cut in range(horizon+1)]
            for count in range(1, horizon+1):
                best = min(max(cost[t] for t in (*chosen, horizon))
                           for chosen in combinations(range(1, horizon), count-1))
                assert fixed_count_minimax(horizon, count, prices) == best
                cases += 1
    for h in range(1, 12):
        n = 1 << h
        # These ranks run through every j-bit prefix in each aligned block of size 2^j.
        ranks = [int(f"{i:0{h}b}"[::-1], 2) for i in range(n)]
        prices = [1, *(j+3 for j in range(1, h+1))]
        for query in (1, n+1, 2*n-1):
            actual = list(absence_hashes_at_cuts((2*r for r in ranks), query))
            expected = [sum(p for j, p in enumerate(prices) if cut & (1 << j))
                        for cut in range(1, n+1)]
            assert actual == expected
            grid_cuts += n
        ordered = sorted(actual[:-1])
        for count in {1, 2, n//2, n}:
            optimum = actual[-1] if count == 1 else max(actual[-1], ordered[count-2])
            assert fixed_count_minimax(n, count, prices) == optimum
            cases += 1
    return cases, grid_cuts


def check_upstream(path):
    """Check JSON lines emitted by merkle_square_absence_reference.go.in."""
    def route(key):
        return int.from_bytes(shake_128(key.encode()).digest(32), "big")

    cases = 0
    with path.open() as data:
        for line in data:
            fixture = json.loads(line)
            routed = [route(key) for key in fixture["keys"]]
            if fixture.get("bit_reversed"):
                n = len(routed)
                height = n.bit_length()-1
                ranked = sorted(routed)
                assert n == 1 << height and len(set(ranked)) == n
                assert routed == [ranked[int(f"{i:0{height}b}"[::-1], 2)] for i in range(n)]
            for probe in fixture["probes"]:
                query = route(probe["key"])
                expected = list(absence_hashes_at_cuts(routed, query))
                assert expected == probe["hashes"]
                assert len(probe["prefix_bytes"]) == len(expected)
                for cut, size in enumerate(probe["prefix_bytes"], 1):
                    assert 0 < size <= 256 * cut.bit_count()
                if fixture.get("bit_reversed"):
                    differences = [256-(query ^ key).bit_length() for key in routed]
                    for depth in range(height//2):
                        assert differences.count(depth)*(1 << (depth+2)) >= n
                    for depth in range(height//2+1):
                        matching = sum(d >= depth for d in differences)
                        assert matching*(1 << depth) <= 4*n
                    assert max(differences) < 2*height
                    for cut, digests in enumerate(expected, 1):
                        weight = sum(j+1 for j in range(cut.bit_length()) if cut & (1 << j))
                        assert weight <= 2*digests and digests <= 6*weight
                cases += len(expected)
    assert cases > 0
    return cases


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--upstream", type=Path)
    args = parser.parse_args()
    count_cases, grid_cuts = check_publication_counts()
    results = {
        "finite_trie_openings": check_finite_populations(),
        "optimal_fixed_price_calendars": check_calendars(),
        "input_dependent_calendar_checks": check_input_dependent_prices(),
        "fixed_count_extrema": count_cases,
        "bit_reversed_grid_proof_counts": grid_cuts,
    }
    if args.upstream:
        results["verified_upstream_proofs"] = check_upstream(args.upstream)
    print(json.dumps(results))
