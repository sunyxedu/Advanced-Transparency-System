"""Exhaust arbitrary candidate/context decision trees and verify matched content bucket codes."""

from functools import cache
from itertools import combinations, permutations
from math import factorial, prod
import json
from pathlib import Path
from random import Random

from payload_match_game import Game, budget, greedy_owners, members, pack_class, pack_greedy, partition_lower, read_greedy, read_partition


OUT = Path("tmp/payload-match-carriage-2026-11-23")


def all_strategies(domain, d, trials, contexts, prices=None):
    prices = [1] * len(contexts) if prices is None else prices
    truth = tuple(permutations(range(domain), d))
    answers = []
    for row in truth:
        answers.append([next((i for i in members(mask) if row[i] == x), -1)
                        for mask in contexts for x in range(domain)])
    @cache
    def visit(pool, found, left):
        if found.bit_count() == d:
            return len(pool)
        if d - found.bit_count() > left or not pool:
            return 0
        best = 0
        for action in range(domain * len(contexts)):
            price = prices[action // domain]
            if price > left:
                continue
            branches = {}
            for i in pool:
                branches.setdefault(answers[i][action], []).append(i)
            best = max(best, sum(visit(tuple(group), found | ((1 << outcome) if outcome >= 0 else 0), left - price)
                                 for outcome, group in branches.items()))
        return best
    return visit(tuple(range(len(truth))), 0, trials)


def complete_code():
    domain, d, trials = 5, 3, 4
    contexts = (3, 5, 6)
    game = Game(d, contexts)
    count, population = game.capacity(domain, trials)
    assignments = tuple(permutations(range(domain), d))
    sets = {}
    def decode(order, row):
        return game.decode(order, lambda c, x: next((i for i in members(contexts[c]) if row[i] == x), None))[0]
    for order in permutations(range(domain), trials):
        good = sum(1 << i for i, row in enumerate(assignments) if decode(order, row) == row)
        assert good.bit_count() == count
        sets.setdefault(good, order)
    outstanding = (1 << population) - 1
    code = []
    while outstanding:
        k = max(sets, key=lambda v: (v & outstanding).bit_count())
        code.append(sets[k])
        outstanding &= ~k
    for row in assignments:
        hint = next(j for j, plan in enumerate(code) if decode(plan, row) == row)
        assert decode(code[hint], row) == row
    return dict(inputs=population, matches_per_plan=count, stored_plans=len(code), advice_bits=(len(code) - 1).bit_length())


def run():
    finite = weighted = realized = envelopes = 0
    for d, m in ((1, 4), (2, 4), (3, 4)):
        sets = tuple(range(1, 1 << d))
        for chosen in (parts for size in range(1, min(3, len(sets)) + 1) for parts in combinations(sets, size)):
            if any(not any(s >> i & 1 for s in chosen) for i in range(d)):
                continue
            game = Game(d, chosen)
            for q in range(d, m + 1):
                answer, all_inputs = game.capacity(m, q)
                optimum = all_strategies(m, d, q, chosen)
                assert optimum == answer
                prices = [1 + i % 2 for i in range(len(chosen))]
                assert game.priced(m, q, prices) == all_strategies(m, d, q, chosen, prices)
                weighted += 1
                order = tuple(range(q))
                covered = 0
                for row in permutations(range(m), d):
                    def reply(c, x):
                        return next((i for i in members(chosen[c]) if row[i] == x), None)
                    recovered, calls = game.decode(order, reply)
                    assert calls <= q
                    if recovered is not None:
                        assert recovered == row
                        covered += 1
                    realized += 1
                assert covered == optimum <= all_inputs
                finite += 1
    rng = Random(687)
    worst_overhead = 0
    for _ in range(300):
        domains = [rng.randrange(1, 65) for _ in range(rng.randrange(1, 6))]
        counts = [rng.randrange(1, min(m, 8) + 1) for m in domains]
        q = rng.randint(sum(counts), sum(domains))
        rows = [rng.sample(range(m), d) for m, d in zip(domains, counts)]
        step = budget(domains, counts, q)
        wire = [pack_class(m, step, row) for m, row in zip(domains, rows)]
        def trial(c, x):
            return rows[c].index(x) if x in rows[c] else None
        recovered, calls = read_partition(domains, counts, q, wire, trial)
        assert all([v[i] for i in range(d)] == row for v, d, row in zip(recovered, counts, rows)) and calls <= q
        lower = partition_lower(domains, counts, q)
        actual = 8 * sum(map(len, wire))
        assert actual >= lower - 1e-8
        worst_overhead = max(worst_overhead, (actual - lower) / sum(counts))
        envelopes += 1
    triangle = Game(3, (3, 5, 6))
    assert triangle.paths(7) == 4 > factorial(2) * factorial(1)
    overlap = 0
    for _ in range(120):
        d, domain, trials = rng.randrange(1, 8), 31, rng.randrange(12, 31)
        masks = [rng.randrange(1, 1 << d) for _ in range(rng.randrange(1, 8))] + [1 << i for i in range(d)]
        values = rng.sample(range(domain), d)
        owners = greedy_owners(d, masks)
        bound = prod(factorial(len(items)) for _, items in owners) * prod(sum(m >> i & 1 for m in masks) for i in range(d))
        assert Game(d, masks).paths((1 << d) - 1) <= 3 ** d * bound
        wire = pack_greedy(domain, masks, values, trials)
        def answer(c, x):
            return next((i for i in members(masks[c]) if values[i] == x), None)
        recovered, calls = read_greedy(d, domain, masks, trials, wire, answer)
        assert recovered == tuple(values) and calls <= trials
        overlap += 1
    return dict(exact_arbitrary_decision_trees=finite, heterogeneous_costs=weighted, source_plan_trials=realized,
                constructive_class_envelopes=envelopes, maximum_extra_bits_per_target=worst_overhead,
                greedy_overlapping_rosters=overlap, complete_three_item_code=complete_code(),
                overlapping_triangle=dict(adaptive_paths=4, best_fixed_owner_paths=2))


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    result = run()
    (OUT / "finite.json").write_text(json.dumps(result, indent=2) + "\n")
    print(result)
