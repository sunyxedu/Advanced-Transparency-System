"""Compare certificates inferred from marginal key counts with all ordered, overlapping memberships."""

from collections import defaultdict
from itertools import product
import json
from random import Random

from posting_observer import Observer, Projected


def table(rows, values):
    return Observer(tuple(tuple(r) for r in rows), tuple(values))


def monitors():
    # Output labels are observed at the end of a requested historical interval.
    return {
        'parity-of-both-counts': table([[q ^ (a.bit_count() % 2) for a in range(4)] for q in range(2)], [0,1]),
        'same-row': table([[int(q == 1 or a == 3) for a in range(4)] for q in range(2)], [0,1]),
        'strict-A-B-A': table([[q + int(q < 3 and bool(a & (1 << (q % 2)))) for a in range(4)]
                               for q in range(4)], [0,0,0,1]),
        'odd-row-with-B': table([[(q ^ 1) | (2 if q & 2 or (q & 1 and a & 2) else 0)
                                   for a in range(4)] for q in range(4)], [0,0,1,1]),
    }


def margins(word, keys):
    return tuple(sum((a >> i) & 1 for a in word) for i in range(keys))


def main():
    rng = Random(348211)
    examples = list(monitors().values())
    for _ in range(42):
        states = rng.randint(1, 5)
        alpha = rng.choice((2, 4))
        t = [[rng.randrange(states) for _ in range(alpha)] for _ in range(states)]
        if rng.randrange(2):
            empty=list(range(states))
            if rng.randrange(2):
                rng.shuffle(empty)
            for q,z in enumerate(empty):
                t[q][0] = z
        examples.append(table(t, [rng.randrange(3) for _ in range(states)]))
    groups = alternatives = 0
    for got in examples:
        m = got.minimized()
        difference = m.counterexample()
        if difference is not None:
            a,b = difference
            assert len(a) == len(b) and margins(a,m.keys) == margins(b,m.keys)
            assert got.value[got.run(a)] != got.value[got.run(b)]
            alternatives += 1
        for n in range(6):
            wanted = defaultdict(set)
            initial = set(rng.sample(range(len(m.step)), rng.randrange(1, len(m.step)+1)))
            for word in product(range(len(m.step[0])), repeat=n):
                assert got.value[got.run(word)] == m.value[m.run(word)]
                wanted[margins(word,m.keys)].update(m.run(word,q) for q in initial)
            for count, out in wanted.items():
                assert m.possible(n, count, initial) == out, (n, count, m, initial, out)
                groups += 1
    margin = monitors()['parity-of-both-counts']
    assert margin.counterexample() is None and margin.possible(2**60, (2**58, 2**53+1)) == {1}
    clocked = table([[((q+1+a.bit_count())%5) for a in range(8)] for q in range(5)],list(range(5)))
    assert clocked.counterexample() is None
    assert clocked.possible(2**60, (71,23,68)) == {(2**60+71+23+68)%5}
    bound = Projected(margin, (47,9))
    assert bound.resolve(64) == (margin,(47,9))
    for columns in ((0,), (1,1), (9,64)):
        try:
            Projected(margin,columns).resolve(64)
        except ValueError:
            pass
        else:
            raise AssertionError('accepted an unlicensed projection')
    joint = monitors()['same-row']
    assert joint.possible(2**60, (1,1)) == {0,1}
    assert joint.possible(2**60, (2**60,1)) == {1}
    clock = monitors()['odd-row-with-B']
    assert {clock.value[q] for q in clock.possible(2**60, (0,1))} == {0,1}
    assert {clock.value[q] for q in clock.possible(2**60, (0,2**60))} == {1}
    try:
        joint.possible(10, (5,5), cells=20)
    except OverflowError:
        pass
    else:
        raise AssertionError('resource limit did not request refinement')
    print(json.dumps(dict(observers=len(examples), exact_comparisons=groups,
                          explicit_counterexamples=alternatives, large_binary_extent=2**60)))


if __name__ == '__main__':
    main()
