"""Check each interval, factor bound and private RMQ against independent finite oracles."""

from itertools import product
from random import Random

from lifetime_transpose import Forward
from ordered_lifetime_ranges import Factors, Minimum, compile_ranges


def check():
    rng = Random(111)
    minima = intervals = 0
    for n in range(1, 48):
        values = [rng.randrange(6) for _ in range(n)]
        index = Minimum(values)
        for i in range(n):
            for j in range(i,n):
                assert values[index.find(i,j)] == min(values[i:j+1])
                minima += 1
    for n,level in product((1,2,5,11,32,53,117),(1,2,3,4)):
        f = Forward(n)
        table = Factors(f,list(range(n)),level)
        for a in range(n):
            for b in range(a+1,n+1):
                pieces = []
                table.get(a,b,pieces)
                assert len(pieces) <= 2*level
                pos = a
                for v in pieces:
                    assert f.low[v] == pos
                    pos = f.high[v]
                assert pos == b
                intervals += 1
    for n in (7,1031,16384):
        qs = sorted({tuple(sorted(rng.sample(range(n+1),2))) for _ in range(n)})
        f = Forward(n)
        output = compile_ranges(f,qs)
        assert all((f.low[h],f.high[h]) == ab for ab,h in output.items())
        assert output == compile_ranges(Forward(n),list(reversed(qs)))
    print(minima,'range minima and',intervals,'exact ordered factor decompositions')


if __name__ == '__main__':
    check()
