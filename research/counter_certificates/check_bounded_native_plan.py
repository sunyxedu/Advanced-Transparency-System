"""Verify arbitrary-position cache optima by enumerating storage choices and every requested leaf."""

from functools import cache
from itertools import product

from native_bounded_cache import Plan
from packed_digit_runs import require


@cache
def trees(n):
    if n == 1:
        return (None,)
    return tuple((a,b) for k in range(1,n) for a in trees(k) for b in trees(n-k))


def index(tree):
    nodes = []
    def rec(t):
        if t is None:
            return -1
        i = len(nodes)
        nodes.append(None)
        nodes[i] = rec(t[0]),rec(t[1])
        return i
    rec(tree)
    return [(len(nodes) if a < 0 else a, len(nodes) if b < 0 else b) for a,b in nodes]


def brute(pairs, mixed):
    n = len(pairs)
    best = [n+1]*5
    for bits in product(range(4 if mixed else 2),repeat=n):
        size = sum(v.bit_count() for v in bits)
        @cache
        def rebuild(v):
            if v == n or bits[v]&1:
                return 0
            a,b = pairs[v]
            if bits[v]&2:
                return 1+min(rebuild(a),rebuild(b))
            return 1+rebuild(a)+rebuild(b)
        def requests(v, price):
            if v == n:
                yield price
            else:
                a,b = pairs[v]
                yield from requests(a, price+(0 if bits[v]&2 else rebuild(b)))
                yield from requests(b, price+(0 if bits[v]&2 else rebuild(a)))
        worst = max(requests(0,0))
        for t in range(worst,len(best)):
            best[t] = min(best[t],size)
    for t,w in enumerate(best):
        require(Plan(pairs,[0],t,mixed=mixed).root_words == [w], 'incorrect arbitrary tree optimum')


def run():
    count = 0
    for n in range(1,7):
        for tree in trees(n):
            pairs = index(tree)
            for mixed in (False,True):
                brute(pairs,mixed)
                count += 5
    perfect = None
    comparisons = 0
    for h in range(1,13):
        perfect = (perfect,perfect)
        pairs = index(perfect)
        for s in range(1,min(7,h+1)):
            t, blocks = (1 << s)-1-s, 1 << (h-s)
            for mixed, optimum in ((False,2*(blocks-1)),(True,blocks-1)):
                require(Plan(pairs,[0],t,mixed=mixed).root_words == [optimum], 'incorrect seeded perfect-tree frontier')
                comparisons += 1
    print(dict(arbitrary_shape_mode_budgets=count,perfect_family_cases=comparisons))


if __name__ == '__main__':
    run()
