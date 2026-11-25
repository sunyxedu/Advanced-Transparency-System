"""Enumerate real dated trees, arbitrary retained words and actual single and joint original sibling sets."""

from fractions import Fraction
from itertools import combinations,product
from math import comb

from native_point_cache_gain import Jobs,single_tree_optimum,population_factors


def leaves(edges,root):
    return [root] if not edges[root] else [u for child in edges[root] for u in leaves(edges,child)]


def cost(edges,root,targets,kept,weights):
    def compute(v):return 0 if v in kept else weights[v]+sum(compute(c) for c in edges[v])
    def visit(v):
        if not targets.intersection(leaves(edges,v)):return compute(v)
        return sum(visit(c) for c in edges[v])
    return visit(root)


def main():
    # There are changed ancestors, shared old children and different ordered bracketings across dates.
    edges=[(),(),(),(),(0,1),(2,3),(4,5),(),(7,1),(8,5),(),(1,2),(7,11),(12,10)]
    roots=[6,9,13];weights=[1+(i%3) for i in range(len(edges))]
    count=0
    for k in (1,2,3):
        for distinct in (False,True):
            jobs=Jobs(edges,roots,k,distinct=distinct,weights=weights,exact=True)
            queries=[]
            for r in roots:
                ls=leaves(edges,r);draws=min(k,len(ls)) if distinct else k
                domain=list(combinations(ls,draws) if distinct else product(ls,repeat=draws))
                queries.extend((r,set(x),Fraction(1,len(domain))) for x in domain)
            for kept in [set()]+[set(t) for n in (1,2,3) for t in combinations(range(len(edges)),n)]:
                oracle=sum(p*cost(edges,r,asks,kept,weights) for r,asks,p in queries)
                assert jobs.cost(kept)==oracle
                need,work=jobs.factors(kept)
                other=population_factors(edges,roots,kept,k,distinct=distinct,weights=weights)
                assert other==(need,work)
                assert all(oracle-jobs.cost(kept|{i})==need[i]*work[i] for i in range(len(edges)) if i not in kept)
                count+=1
            order,gains,_=jobs.greedy(8,check=True)
            for cap in range(1,5):
                best=min(jobs.cost(set(t)) for t in combinations(range(len(edges)),cap))
                gap=jobs.cost(set(order[:cap]))-best
                assert sum(gains[:cap])>=Fraction(cap**cap-(cap-1)**cap,cap**cap)*(jobs.cost(set())-best)
                assert gap>=0
    for r in roots:
        one=Jobs(edges,[r],3,distinct=True,exact=True,weights=weights)
        for cap in range(5):
            value,selected=single_tree_optimum(edges,r,cap,3,distinct=True,weights=weights)
            assert value==min(one.cost(set(t)) for t in combinations(range(len(edges)),cap))
    print(count,"exact cold single/multiproof expectations and all one-word marginals; local greedy and subset optima verified")


if __name__=='__main__':main()
