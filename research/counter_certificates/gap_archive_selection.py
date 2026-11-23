"""Choose disjoint common gap claims and which readers activate a cold certificate for a fixed price grammar."""

from dataclasses import dataclass
from itertools import combinations

from packed_digit_runs import require


@dataclass(frozen=True)
class Candidate:
    start: int
    end: int
    prover_words: int
    publisher_fee: int
    # Net savings to each proof-mode cohort, including its advertised geometry and best literal/omitted mode.
    savings: tuple


def select(candidates, setup, budget):
    """Return minimum lifecycle premium vs all-literal, in the exact supplied additive tariff units."""
    from bisect import bisect_right
    require(type(budget) is int and budget >= 0 and all(x >= 0 for x in setup), "invalid lifecycle charges")
    items = sorted(enumerate(candidates), key=lambda t: (t[1].end, t[1].start))
    require(all(0 <= e.start < e.end and type(e.prover_words) is int and e.prover_words >= 1
                and e.publisher_fee >= 0 and len(e.savings) == len(setup) for _, e in items),
            "invalid native interval price")
    ends = [e.end for _, e in items]
    previous = [bisect_right(ends, e.start) for _, e in items]
    best, result, users = 0, (), ()
    for n in range(1, len(setup) + 1):
        for active in combinations(range(len(setup)), n):
            tables = [[0] * (budget + 1)]
            for i, (_, entry) in enumerate(items):
                price = sum(entry.savings[j] for j in active) - entry.publisher_fee
                omit = tables[-1]
                row = omit.copy()
                if price > 0 and entry.prover_words <= budget:
                    adjacent = tables[previous[i]]
                    for b in range(entry.prover_words, budget + 1):
                        row[b] = max(omit[b], adjacent[b - entry.prover_words] + price)
                tables.append(row)
            score = tables[-1][-1] - sum(setup[j] for j in active)
            if score <= best:
                continue
            selected, b, j = [], budget, len(items)
            while j:
                if tables[j][b] == tables[j - 1][b]:
                    j -= 1
                else:
                    label, item = items[j - 1]
                    selected.append(label)
                    b -= item.prover_words
                    j = previous[j - 1]
            best, result, users = score, tuple(reversed(selected)), active
    return -best, result, users
