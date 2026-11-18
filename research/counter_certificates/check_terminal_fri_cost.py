"""Count Miden-style fixed-arity FRI root recomputation and terminal interval fan-in."""

from itertools import combinations
import json
from random import Random


def merged_path(height, leaves):
    active = set(leaves)
    if not active or min(active) < 0 or max(active) >= 1 << height:
        raise ValueError('a nonempty batch inside the committed tree is required')
    hints = compressions = 0
    for _ in range(height):
        parents = {index >> 1 for index in active}
        hints += 2*len(parents)-len(active)
        compressions += len(parents)
        active = parents
    assert active == {0}
    return hints, compressions


def fri_rounds(height, final_height, fold_bits, queries):
    if not 1 <= fold_bits <= 3 or final_height < fold_bits-1:
        raise ValueError('unsupported folding geometry')
    if height < 0 or not queries or any(not 0 <= index < 1 << height for index in queries):
        raise ValueError('nonempty query set inside the initial domain required')
    indices = set(queries)
    rows = []
    while height > final_height:
        height -= fold_bits
        indices = {q & ((1 << height)-1) for q in indices}
        rows.append(merged_path(height, indices))
    return rows


def prices(horizon, beta):
    return [0]+[(1+(f-1).bit_length())**beta for f in range(1, horizon+1)]


def max_children(costs, budget):
    # Removing terminal jobs leaves at most this many immediate children,
    # even if each terminal can spend all of a shared budget on its arity.
    best = [0]
    for v in range(1, budget+1):
        best.append(max([best[-1]]+[f+best[v-cost] for f, cost in enumerate(costs[1:], 1) if cost <= v]))
    return best


def check():
    subsets = batches = budgets = 0
    for height in range(5):
        n = 1 << height
        for k in range(1, n+1):
            minimum = (n-k).bit_count()
            assert minimum == height-(k-1).bit_count()
            for leaves in combinations(range(n), k):
                hints, inner = merged_path(height, leaves)
                assert hints >= minimum and inner >= height
                subsets += 1
            assert merged_path(height, range(k))[0] == minimum
    rng = Random(379801)
    for h in range(45):
        for g in (1, 2, 3):
            for end in (g-1, g+2, g+6):
                rounds = max(0, (h-end+g-1)//g)
                lower = rounds*h - g*rounds*(rounds+1)//2
                for count in {1, min(4, 1 << h), min(73, 1 << h)}:
                    queries = rng.sample(range(1 << h), count)
                    rows = fri_rounds(h, end, g, queries)
                    assert len(rows) == rounds and sum(compress for _, compress in rows) >= lower
                    hint_bound = sum(max(0, h-j*g-(count.bit_length()-1)) for j in range(1, rounds+1))
                    assert sum(hints for hints, _ in rows) >= hint_bound
                    if count == 1:
                        assert sum(hints for hints, _ in rows) == lower == sum(compress for _, compress in rows)
                    batches += 1
    for beta in (1, 2, 3, 4):
        tariff = prices(128, beta)
        exact = max_children(tariff, 128)
        for budget in range(1, 129):
            biggest = max(f for f, cost in enumerate(tariff) if cost <= budget)
            assert biggest <= exact[budget] <= budget*biggest
            assert biggest == min(128, 1 << max(j for j in range(9) if (1+j)**beta <= budget))
            budgets += 1
    return dict(exhaustive_binary_openings=subsets, folded_query_batches=batches, terminal_budgets=budgets)


if __name__ == '__main__':
    print(json.dumps(check(), sort_keys=True))
