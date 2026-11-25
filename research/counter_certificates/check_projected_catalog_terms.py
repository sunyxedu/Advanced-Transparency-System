"""Independent small exact enumeration using actual ordered binary terms."""

from functools import cache
from itertools import permutations, product
import json
from random import Random

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from projected_catalog_builder import build
from projected_catalog_optimum import costs, fit, unrestricted


@cache
def trees(leaves):
    if len(leaves)==1:
        return (leaves[0],)
    return tuple((a,b) for k in range(1,len(leaves)) for a,b in
                 product(trees(leaves[:k]),trees(leaves[k:])))


@cache
def closure(tree):
    if isinstance(tree,int):
        return frozenset()
    a,b=tree
    return frozenset([tree])|closure(a)|closure(b)


def clipped(tree, included):
    if isinstance(tree,int):
        return tree if tree in included else None
    a,b=[clipped(child,included) for child in tree]
    return b if a is None else a if b is None else (a,b)


def height(tree):
    return 0 if isinstance(tree,int) else 1+max(map(height,tree))


def windows(order):
    return [tuple(sorted(order[i:i+size])) for power in range(1,len(order).bit_length())
            for size in (1<<power,) for i in range(0,len(order),size)]


def exact_projection(tree, intervals):
    return len(frozenset().union(*(closure(clipped(tree,set(xs))) for xs in intervals)))


def independent_example(order):
    intervals=windows(order)
    projected=min((exact_projection(k,intervals),repr(k),k) for k in trees(tuple(sorted(order))))
    # Seven roots. Four two-leaf orders have one shape each; the two
    # four-leaf catalogues have five each and the final root has 429.
    allocations=0
    best=None
    for roots in product(*(trees(xs) for xs in intervals)):
        allocations+=1
        amount=len(frozenset().union(*(closure(t) for t in roots)))
        if best is None or amount<best[0]:
            best=amount,roots
    require(best[0]==unrestricted(order) and projected[0]==fit(order)[0],
            'exact hash-consed witnesses vs independent supports disagree')
    return dict(temporal_order=order,temporal_catalogues=intervals,projected=projected[0],
                best_global_key_tree=projected[2],unrestricted=best[0],independent_roots=best[1],
                enumerated_unrestricted_families=allocations)


def main():
    order=(6,3,0,2,4,1,7,5)
    fixture=independent_example(order)
    require((fixture['unrestricted'],fixture['projected'])==(13,14),'claimed strict separation failed')
    rng=Random(9162)
    audited=splits=0
    for order in [*permutations(range(4)),order,*[tuple(rng.sample(range(8),8)) for _ in range(5)]]:
        n=len(order)
        by_position={k:t for t,k in enumerate(order)}
        windows0=windows(order)
        for a in range(n):
            for b in range(a+1,n):
                in_order=sorted((by_position[k],k) for k in range(a,b+1))
                seen={tuple(x for x in run if a<=x<=b) for run in windows0}
                direct=[sum(1 for p in seen if p and p[0]<=k<p[-1]) for k in range(a,b)]
                require(direct==list(costs(in_order,a,b)), 'different exact projected split charge')
                splits+=b-a
        possible=[(height(tree),exact_projection(tree,windows0)) for tree in trees(tuple(range(n)))]
        for h in [None,*range((n-1).bit_length(),n)]:
            value,tree=fit(order,h)
            optimum=min(v for depth,v in possible if h is None or depth<=h)
            require(value==optimum==exact_projection(tree,windows0) and (h is None or height(tree)<=h),
                    'invalid height-bounded global projection')
            leaves=[TreeHash.leaf(v.to_bytes(8,'big')) for v in range(n)]
            dag,levels=build(tree,order,leaves)
            realized=[]
            for i,(_,a,b,digest) in enumerate(dag):
                realized.append(i if a is None else (realized[a],realized[b]))
                expected=leaves[i] if a is None else TreeHash.join(dag[a][3],dag[b][3])
                require(digest==expected,'incorrect original SHA projection')
            predicted=[clipped(tree,set(s)) for s in windows0]
            got=[realized[r] for stage in levels[1:] for r in stage]
            require(got==predicted and len(dag)-n==value and len(set(realized))==len(realized),
                    'output-sensitive catalogue DAG missed or duplicated a proper native join')
            audited+=1
    print(json.dumps(dict(reconstructed=fixture,global_height_optima=audited,direct_tariffs=splits)))


if __name__=='__main__':
    main()
