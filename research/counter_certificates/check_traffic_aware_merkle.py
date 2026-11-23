"""Check the published pair example and the exact fixed-tree path, update and multiproof identities."""

from fractions import Fraction
from itertools import combinations
from random import Random
from traffic_aware_merkle import Training,codes,flatten,pair_tree,paper_score,weight_balance


def check():
    edges={(0,1):8,(1,2):60,(2,3):20,(3,4):8,(4,5):2,(5,6):1,(0,7):1}
    frames=[pair for pair,count in edges.items() for _ in range(count)];training=Training(frames)
    def score(shape):return sum(n*paper_score(shape,pair) for pair,n in edges.items())
    pair=pair_tree(range(8),edges,Fraction(1,5))
    assert score(pair)==382 and score(training.pairs_first(Fraction(1,5)))==382
    assert score(weight_balance(list(range(8)),training.weights))==411
    assert score((((0,3),(1,2)),((4,5),(6,7))))==447
    assert score(training.shape('partition-balance'))==444
    # With min relative weight exactly alpha the Algorithm 4 pair is not joined beforehand.
    assert training.pairs_first(Fraction(2))==training.shape('huffman')
    for method in ('huffman','pairs','partition','partition-balance','heaviest'):
        shape=training.shape(method);paths=codes(shape)
        assert sorted(flatten(shape))==list(range(8))
        for n in range(1,9):
            for batch in combinations(range(8),n):
                internal={paths[k][:j] for k in batch for j in range(len(paths[k]))}
                terminals=set(paths[k] for k in batch)
                outside=[p+b for p in internal for b in '01' if p+b not in internal and p+b not in terminals]
                e=paper_score(shape,batch)
                assert len(internal)==e-len(batch)+1 and len(outside)==e-2*(len(batch)-1)
    # The new primary control is used directly on whole release sets.
    h=Training([(0,1,2),(0,1,2),(3,4),(1,3),(5,)]).shape('heaviest')
    assert set(flatten(h))==set(range(6))
    rng=Random(51657)
    for _ in range(80):
        n=rng.randrange(2,7);data=[tuple(range(n))]
        data.extend(tuple(sorted(rng.sample(range(n),rng.randint(1,n)))) for _ in range(rng.randrange(7)))
        shape=Training(data).best_first();siblings=set()
        def mark(v):
            if type(v) is int:return 1<<v
            a,b=map(mark,v);siblings.add(tuple(sorted((a,b))));return a|b
        mark(shape)
        def pop(mask):return sum(any(mask>>k&1 for k in q) for q in data)
        def legal(active):
            if len(active)==1:return True
            pairs=list(combinations(sorted(active),2));best=min(pop(a|b) for a,b in pairs)
            return any(legal((active-{a,b})|{a|b}) for a,b in pairs if (a,b) in siblings and pop(a|b)==best)
        assert legal({1<<k for k in range(n)})
    print('Figure 7 pair score 3.82, weight-balance 4.11, combined 4.44; 1,275 path identities and 80 direct greedy checks')


if __name__=='__main__':check()
