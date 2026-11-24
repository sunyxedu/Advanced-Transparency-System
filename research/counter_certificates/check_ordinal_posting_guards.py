"""Compare ordinal-aware inference with explicit possible old shapes and all small proof choices."""

from itertools import combinations,product
from random import Random

from check_optimal_posting_guards import cost
from ct_cold_disclosure import TreeHash
from optimal_posting_guards import make,pair
from ordinal_posting_guards import entails,plan
from rank_page_cover import Directory
from vindex_history import leaf


def possible(heights,guards,start,last,ends):
    occupied=0
    prev=start-1
    for h,(kind,d),p in zip(heights,guards,ends,strict=True):
        if h<d or kind=='equal' and h!=d:
            return False
        occupied+=1<<h
        if p is not None:
            if p-prev<occupied:
                return False
            occupied=0
            prev=p
    return last-prev-1>=occupied


def check():
    rng=Random(421)
    formulas=prices=0
    for _ in range(750):
        m=rng.randrange(1,5)
        heights=sorted(rng.sample(range(5),m),reverse=True)
        s=rng.randrange(m+1)
        b=rng.randrange(heights[s-1]+1) if s else 0
        start=rng.choice((0,10**7,(1<<62)-14))
        ends=[]
        p=start-1
        for h in heights:
            p+=(1<<h)+rng.choice((0,0,1,2,30))
            ends.append(p)
        last=p+1+rng.randrange(3)
        needs=[('equal',h) if i>=s else ('min',b if i==s-1 else 0) for i,h in enumerate(heights)]
        choices=[[('equal',h),*(('min',d) for d in range(h+1))] for h in heights]
        patterns=[tuple(rng.choice(v) for v in choices) for _ in range(4)]
        shapes=[group[::-1] for group in combinations(range((last-start).bit_length()),m)]
        for guards in patterns:
            opened=[p if kind=='equal' else None for p,(kind,d) in zip(ends,guards,strict=True)]
            consistent=[state for state in shapes if possible(state,guards,start,last,opened)]
            assert consistent
            yes=all(all(h>=d and (kind!='equal' or h==d) for h,(kind,d) in zip(state,needs,strict=True))
                    for state in consistent)
            assert entails(guards,needs,start,last,opened)==yes
            formulas+=1
        best=None
        for guards in product(*choices):
            opened=[p if kind=='equal' else None for p,(kind,d) in zip(ends,guards,strict=True)]
            if entails(guards,needs,start,last,opened):
                price=cost(guards,ends)
                best=price if best is None else min(best,price)
        result=plan(heights,ends,s,b,start)
        assert cost(result,ends)==best,(heights,ends,s,b,start,last,result,best)
        prices+=1
    positions=list(range(1630))
    tree=Directory(TreeHash,True)
    for p in positions:
        tree.append_leaf(leaf(p))
    pairs=0
    for n in range(1,540):
        for k in {1,2,3,13,n//2+1,n+3}:
            for counted in (False,True):
                wire=make(tree.at(n),positions,k,counted=counted,ordinal_start=0)
                assert pair(0,n,positions[n:n+k],wire)==(tree.at(n).root,tree.at(n+k).root)
                pairs+=1
    print(formulas,'explicit shape implications;',prices,'global wire optima;',pairs,'original root pairs')


if __name__=='__main__':
    check()
