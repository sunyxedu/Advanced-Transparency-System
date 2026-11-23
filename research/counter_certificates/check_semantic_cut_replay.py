"""Enumerate indistinguishable source tapes, query outputs, checkpoint placements and replay options."""

from itertools import combinations, product
from random import Random

from semantic_cut_replay import EMPTY, Gap, Head, demand, determine, interval, required_prefixes


def summary(bits, cuts):
    return tuple(Head.of(bits & ((1 << t) - 1)) for t in cuts)


def gaps(cuts, heads):
    return [Gap.between(a, b, left, right)
            for a, b, left, right in zip((0, *cuts[:-1]), cuts, (EMPTY, *heads[:-1]), heads, strict=True)]


def answer(bits, lo, hi, latest):
    hits = [i for i in range(lo, hi) if bits >> i & 1]
    return tuple(hits[-1:] if latest else hits)


def max_cost(length, initial):
    return 0 if initial and length <= 3 else max(0, length - 2)


def uniform_work(n, count, independently_runnable):
    if n <= 2 * count + 1:
        return 0
    return n - 2 * count - int(independently_runnable and count > 1)


def placements():
    tested = layouts = 0
    for n in range(1, 9):
        optimum = {}
        for w in range(1, n + 1):
            for inner in combinations(range(1, n), w - 1):
                cuts = (*inner, n)
                starts = (0, *inner)
                lengths = [b - a for a, b in zip(starts, cuts, strict=True)]
                predicted = [max_cost(x, i == 0) for i, x in enumerate(lengths)]
                theory = (max((a + x for a, x in zip(starts, predicted) if x), default=0), sum(predicted))
                classes = {}
                for x in range(1 << n):
                    classes.setdefault(summary(x, cuts), []).append(x)
                observed = [0, 0]
                for heads, family in classes.items():
                    for bits in family:
                        last = [0, 0]
                        for a, b in zip(starts, cuts, strict=True):
                            diff = [(bits ^ other) & interval(a, b) for other in family]
                            possible = [((x & -x).bit_length()) for x in diff if x]
                            end = max(possible, default=0)
                            if end:
                                last[0] = max(last[0], end)
                                last[1] += end - a
                        assert last == [sum(b - a for a, b in required_prefixes(
                            {0: gaps(cuts, heads)}, {0: bits}, {0: [(0, n, False)]}, reset))
                            for reset in [(0,), starts]]
                        observed = list(map(max, observed, last))
                        tested += 1
                assert tuple(observed) == theory
                for j in (0, 1):
                    k = w, j
                    optimum[k] = min(optimum.get(k, n), observed[j])
                layouts += 1
            for j in (0, 1):
                assert optimum[w, j] == uniform_work(n, w, bool(j))
    return dict(tapes_for_layouts=tested, all_layouts=layouts)


def membership():
    checked = 0
    for n in range(1, 8):
        windows = [(a, b, latest) for a in range(n + 1) for b in range(a, n + 1)
                   for latest in (False, True)]
        for bits in range(1 << n):
            head = Head.of(bits)
            for given in (head, None):
                gap = Gap.between(0, n, EMPTY, given)
                alternatives = [v for v in range(1 << n) if given is None or Head.of(v) == given]
                for a, b, latest in windows:
                    target = answer(bits, a, b, latest)
                    wrong = [bits ^ v for v in alternatives if answer(v, a, b, latest) != target]
                    exact = max(((d & -d).bit_length() for d in wrong), default=0)
                    assert gap.first_stop(bits, demand(bits, [(a, b, latest)])) == exact
                    known, unresolved = gap.partial(bits, (1 << exact) - 1)
                    assert determine(known, unresolved, a, b, latest) == sum(1 << i for i in target)
                    checked += 1
    return checked


def crossing_queries():
    rng = Random(4032)
    for _ in range(750):
        n = rng.randint(2, 7)
        qs = {key: [] for key in (0, 1)}
        for key in qs:
            for _ in range(3):
                a = rng.randrange(n + 1)
                qs[key].append((a, rng.randint(a, n), bool(rng.randrange(2))))
        actual = [rng.randrange(1 << n) for _ in qs]
        cuts = [i for i in range(1, n) if rng.randrange(3) == 0] + [n]
        heads = [summary(x, cuts) for x in actual]
        by_key = {k: gaps(cuts, heads[k]) for k in qs}
        starts = [0] + [i for i in cuts[:-1] if rng.randrange(2)]
        optimum = n
        regions = list(zip(starts, [*starts[1:], n]))
        for ends in product(*(range(a, b + 1) for a, b in regions)):
            price = sum(e - a for (a, _), e in zip(regions, ends))
            if price >= optimum:
                continue
            mask = sum(interval(a, e) for (a, _), e in zip(regions, ends))
            sound = True
            for k in qs:
                gold = [answer(actual[k], *q) for q in qs[k]]
                alternatives = (v for v in range(1 << n)
                                if not (v ^ actual[k]) & mask and summary(v, cuts) == heads[k])
                sound = sound and all([answer(v, *q) for q in qs[k]] == gold for v in alternatives)
            if sound:
                optimum = price
        got = required_prefixes(by_key, actual, qs, starts)
        assert sum(b - a for a, b in got) == optimum
    return 750


if __name__ == "__main__":
    import json
    print(json.dumps(dict(**placements(), single_key_windows=membership(), multikey_batches=crossing_queries())))
