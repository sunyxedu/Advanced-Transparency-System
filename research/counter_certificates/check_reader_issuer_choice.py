"""Exhaust all actual route assignments and extra licensed views for small arbitrary tariffs."""

from itertools import product
from random import Random

from reader_issuer_choice import optimize


def check():
    r=Random(6192)
    for _ in range(300):
        e=r.randrange(1,5);n=r.randrange(1,6)
        cuts=[r.randrange(1,8) for _ in range(n)]
        keys=[r.randrange(3) for _ in range(n)]
        dirs={k:[r.randrange(15) for _ in range(e)] for k in keys}
        costs=[[None if r.randrange(4)==0 else r.randrange(20) for _ in range(e)] for j in range(n)]
        fees=[r.randrange(20) for _ in range(1<<e)]
        raw=[r.randrange(1,10)]
        for i in range(7):
            raw.append(raw[-1]+r.randrange(15))
        opt,h,v,sel,_=optimize(cuts,keys,costs,dirs,fees,raw.__getitem__)
        best=None
        for replay in range(8):
            jobs=[j for j in range(n) if cuts[j]>replay]
            for routes in product(range(e),repeat=len(jobs)):
                if any(costs[j][i] is None for j,i in zip(jobs,routes)):
                    continue
                target=sum(1<<i for i in set(routes))
                rights=min(fees[s] for s in range(1<<e) if s&target==target)
                paths=sum(dirs[k][i] for k,i in set(zip((keys[j] for j in jobs),routes)))
                value=raw[replay]+rights+paths+sum(costs[j][i] for j,i in zip(jobs,routes))
                best=value if best is None else min(best,value)
        assert opt==best
        used={(keys[j],i) for j,i in enumerate(sel) if i is not None}
        assert opt==raw[h]+fees[v]+sum(dirs[k][i] for k,i in used)+sum(costs[j][i] for j,i in enumerate(sel) if i is not None)
    print('300 explicit multi-view, replay and shared-opening optima agreed')


if __name__=='__main__':
    check()
