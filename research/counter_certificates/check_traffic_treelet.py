"""Exhaust all legal nested treelet regroupings independently, including old preimages and hard lookup height."""

from functools import lru_cache
from itertools import combinations,permutations,product
from random import Random
from traffic_treelet import Optimizer,evaluate


@lru_cache(None)
def skeleton(xs):
    if len(xs)==1:
        return (xs[0],)
    out = []
    for j in range(1,len(xs)):
        out.extend((l,r) for l in skeleton(xs[:j]) for r in skeleton(xs[j:]))
    return tuple(out)


@lru_cache(None)
def options(tree,k):
    if type(tree) is int:
        return (tree,)
    @lru_cache(None)
    def cuts(v):
        result = [(v,)]
        if type(v) is not int:
            result.extend(x+y for x in cuts(v[0]) for y in cuts(v[1]) if len(x)+len(y)<=k)
        return result
    legal = set()
    for f in cuts(tree):
        if len(f)==1:
            continue
        for rolled in product(*(options(x,k) for x in f)):
            for ordered in permutations(rolled):
                legal.update(skeleton(ordered))
    return tuple(legal)


def main():
    rng = Random(885)
    count = 0
    for original in (((0,1),(2,(3,4))), ((0,2),(1,3)), (((4,1),3),(0,2))):
        n = len(set(walk(original)))
        for _ in range(3):
            masks = {i:rng.randrange(1,256) for i in range(n)}
            for pruned,k in product((False,True),range(2,n+1)):
                _,_,original_nodes = evaluate(original,masks,pruned=pruned)
                candidates = []
                for tree in options(original,k):
                    cost,ht,terms = evaluate(tree,masks,pruned=pruned)
                    candidates.append((cost,ht,len(terms-original_nodes)))
                for fee in (0,1,3):
                    dp = Optimizer(original,masks,width=k,migration=fee,pruned=pruned)
                    for h in (None,(n-1).bit_length()):
                        optimum = min((c+fee*b,b,d) for c,d,b in candidates if h is None or d<=h)
                        got = dp.best(h)
                        raw,height,terms = evaluate(got.shape,masks,pruned=pruned)
                        assert (got.cost,got.changes,got.height)==optimum
                        assert got.cost==raw+fee*len(terms-original_nodes) and height==got.height
                        count+=1
    print(count,'exact traffic, unchanged native subtrees, and height-constrained optima')


def walk(t):
    if type(t) is int:
        yield t
    else:
        yield from walk(t[0])
        yield from walk(t[1])


if __name__=='__main__':
    main()
