"""Compare path-polynomial prices to literal original ancestor paths and membership work."""

from itertools import product
from random import Random
from pathlib import Path
from tempfile import TemporaryDirectory

from check_lifetime_query_chains import native_family
from native_path_prices import path_prices, permutation_prices
from native_query_coverage import Marginals, all_name_demand
from vindex_dated_plan import NativePlan
from vindex_lifetime_cache import native_lifetimes


def test():
    with TemporaryDirectory() as directory:
        native_family(2,2,area=Path(directory))
        plan=NativePlan(Path(directory)/"2-2"/"original")
    pins,rows,_=native_lifetimes(plan)
    demand=all_name_demand(plan)
    rng=Random(28694)
    checked=0
    for _ in range(30):
        hard=pins|{v for v in rows if rng.randrange(8)==0}
        q=rng.randrange(1,7)
        marks=[rng.randrange(q+1) for _ in plan.hashes]
        first,edge,low,tie,relaxed=path_prices(plan,demand,hard,marks,q)
        expected_low=[0]*len(marks)
        expected_tie=expected_low.copy()
        expected_first=expected_edge=expected_relaxed=0
        for u,weight in enumerate(demand):
            pending=[(u,())]
            while pending:
                v,ancestors=pending.pop()
                if v in hard:
                    continue
                path=(*ancestors,v)
                total=sum(marks[i] for i in path)
                if total<q:
                    expected_first+=weight
                    expected_relaxed+=weight*(q-total)
                    for i in path:expected_low[i]+=weight
                elif total==q:
                    expected_edge+=weight
                    for i in path:expected_tie[i]+=weight
                if v<plan.branch_rows:
                    pending.extend((c,path) for c in plan.pairs[v])
        assert (first,edge,low,tie,relaxed)==(expected_first,expected_edge,expected_low,expected_tie,expected_relaxed)
        ids=[j for j,v in enumerate(rows) if v not in hard]
        rng.shuffle(ids)
        gains=permutation_prices(plan,demand,hard,rows,ids)
        bare=Marginals(plan,demand,hard).cost
        for bits in product((0,1),repeat=len(ids)):
            selected=[j for j,b in zip(ids,bits,strict=True) if b]
            chosen={rows[i] for i in selected}
            actual=Marginals(plan,demand,hard|chosen).cost
            assert bare-actual>=sum(gains[j] for j in selected)
            for den,num in ((1,0),(2,1),(1,1)):
                lower=den*first+num*edge-sum(den*low[v]+num*tie[v] for v in chosen)
                assert lower<=den*actual
            checked+=1
    print(checked,"native caches cross-checked against explicit ancestor paths")


if __name__=="__main__":
    test()
