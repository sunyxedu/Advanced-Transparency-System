"""Independently check marked lower bounds and compressed historic prefix routing."""

from itertools import combinations
from random import Random

from laminar_rank_marks import Codec
from laminar_rank_routes import Routes


def main():
    cases = subs = cells = 0
    for height, word in ((1, 5), (7, 8), (64, 64)):
        for method in ('absolute', 'sample', 'mixed'):
            codec = Codec(method, height, word)
            limit = min((1 << word)-1, 4096)
            marks = [None]+[codec.decode_at(codec.encode([(height,i)]),height) for i in range(1,limit+1)]
            for count in range(limit+1):
                lower = 0
                for j in codec.witness(count):
                    lower = marks[j].after(lower,1)
                assert lower == count
                cases += 1
            for size in range(11):
                for sample in combinations(range(1,11),size):
                    lower = 0
                    for i in sample:
                        lower = marks[i].after(lower,1)
                        assert lower <= i
                    subs += 1
    rng = Random(33482)
    for h, n in ((1,27),(4,140),(11,159),(256,99)):
        owners = [rng.getrandbits(h) for _ in range(33)]
        keys = [rng.choice(owners) for _ in range(n)]
        index = Routes(h)
        for i, k in enumerate(keys):
            runs = index.append(k)
            last = 0
            for stop, count in runs:
                for d in range(last+1,stop+1):
                    assert sum(x >> (h-d) == k >> (h-d) for x in keys[:i+1]) == count
                last = stop
            assert last == h
        for end in range(0,n+1,3):
            for key in [*owners[:6],rng.getrandbits(h)]:
                actual = {d:[Routes.locate(path, j+1) for j in range(c)] for d,c,path in index.groups(key,end)}
                expect = {}
                for i,x in enumerate(keys[:end]):
                    depth = h-(x ^ key).bit_length()+1
                    expect.setdefault(depth,[]).append(i)
                assert actual == expect
                cells += len(actual)
    print(dict(targets=cases,untrusted_ordered_subsequences=subs,historic_cells=cells))


if __name__ == '__main__':
    main()
