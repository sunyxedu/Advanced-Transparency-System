"""Check weighted per-age codes against all feasible length vectors and all possible raw-key window endings."""

from itertools import product
from random import Random
import argparse,json
from pathlib import Path
from check_sorted_edit_edges import config
from ct_cold_disclosure import TreeHash
from age_biased_catalogue import budget,geometry
from validity_history import History
from validity_code_lengths import optimum,design,marginals,CodeGeometry


def small():
    rng=Random(609);cases=0
    for n in range(2,8):
        for _ in range(20):
            bounds=[rng.randint(1,4) for _ in range(n)]
            if sum(1<<(4-v) for v in bounds)>16:continue
            prices=[rng.randrange(11) for _ in bounds]
            result=optimum(prices,bounds);fee=lambda ls:sum(x*y for x,y in zip(ls,prices,strict=True))
            assert fee(result)==min(fee(v) for v in product(*(range(1,d+1) for d in bounds)) if sum(1<<(4-z)for z in v)<=16)
            cases+=1
    raw=[bytes([i]) for i in range(25)]
    rows=sorted((k,i,TreeHash.leaf(v)) for i,v in enumerate(raw) for k in {2*i%13,2*i%17})
    x=History(rows);p,universe=marginals(x,len(raw));observed=[0]*len(p)
    for h in range(1,len(raw)+1):
        for k in universe:observed[x.find(k,h)[0]]+=h
    assert p==observed
    return dict(brute_code_instances=cases,weighted_original_queries=sum(p))


def measure(a):
    s,m,old=config(a)
    x=History([(k,p,old.raw_hashes[p]) for k,p in sorted(old.terms)])
    n=len(x.objects);g=geometry(n)
    depths=[len(g.path(i)) for i in range(n)]
    result={}
    for extra in (0,1,2,8):
        lengths,rank,hist,weights=design(x,a.end,extra=extra)
        total=sum(weights)
        best=sum(v*w for v,w in zip(lengths,weights,strict=True))
        base=sum(v*w for v,w in zip(depths,weights,strict=True))
        assert best<=base
        layout=CodeGeometry(hist)
        for i in range(n):
            pos=rank[i];start=0;end=n;wait=0
            while end>start+1:
                mid=layout.split(start,end);wait+=1
                if mid<=pos:start=mid
                else:end=mid
            assert lengths[i]==wait
        result[extra]=dict(windows=total,count=n,constrained_minimum=best,ordinal_total=base,optimal_mean=best/total,
             ordinal_mean=base/total,maximum_depth=max(lengths),max_over_budget=max(l-budget(i) for i,l in enumerate(lengths)),
             histogram=hist,zero_weight=sum(w==0 for w in weights))
    (a.root/(a.case+str(a.end)+'-lengths.json')).write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('end',type=int,nargs='?')
    p.add_argument('--root',type=Path,default=Path('tmp/age-validity-2026-11-22'));a=p.parse_args()
    print(json.dumps(small() if a.case=='test' else measure(a),sort_keys=True))
