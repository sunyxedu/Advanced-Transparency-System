"""Directly check the cache/time penalty recurrence and apply it to every bracketing of a real hash trace."""

from functools import cache
from itertools import product
import json

from archive_lifetime_bound import bounds,tree_potential
from check_native_archive_cover import reversed_index,trace


@cache
def trees(a,b):
    if a+1==b:
        return (a,)
    return tuple((u,v) for m in range(a+1,b) for u,v in product(trees(a,m),trees(m,b)))


def direct(t,kept,weights,price,beta):
    if type(t) is int:
        return 1,0,0,0
    a,b=t
    n,u,qa,sa=direct(a,kept,weights,price,beta)
    m,v,qb,sb=direct(b,kept,weights,price,beta)
    hit=t in kept
    return n+m,0 if hit else 1+u+v,qa+qb+n*v+m*u,sa+sb+(weights[n+m] if hit else 0)


def regression():
    trials=0
    for n in range(2,7):
        weights=[(7*i+3)%(n+2) for i in range(n+1)]
        values=tree_potential(weights,2)
        for beta in (0,1,4):
            exact=10**10
            for t in trees(0,n):
                todo=[t]
                inner=[]
                while todo:
                    x=todo.pop()
                    if type(x) is tuple:
                        inner.append(x)
                        todo.extend(x)
                for mask in range(1<<len(inner)):
                    cache_={x for i,x in enumerate(inner) if mask>>i&1}
                    _,fresh,checks,archive=direct(t,cache_,weights,2,beta)
                    exact=min(exact,archive+2*(checks+beta*fresh))
                    trials+=1
            assert values(n,beta)==exact
    return trials


def main():
    reports=[]
    for m,e in ((4,4),(8,8),(16,16),(32,16),(64,32)):
        old=list(range(0,2*m,2))
        order=[2*reversed_index(i,m.bit_length()-1)+1 for i in range(m)]
        all_views=[tuple(sorted(old+order[:i*m//e])) for i in range(e+1)]
        late=all_views[(e+1)//2:]
        free={1,2,3,*map(len,all_views)}
        results=bounds(late,free,[0,1,2,4,8,16,32],(1,2,4,8,12,16,24,32,48,64,96,128,256,512,1024,4096))
        retries=0
        if m<=8:
            for form in ('slab','rfc'):
                model=trace(m,e,form)
                for t,z in results.items():
                    out=model.optimize(t)
                    assert z['minimum_distinct_stored']<=out['upper']
                    retries+=1
        reports.append(dict(base_keys=m,issued_after_base=e,lower=results,compared_caches=retries))
    print(json.dumps(dict(exhaustive_trees_and_caches=regression(),traces=reports),sort_keys=True))


if __name__=='__main__':
    main()
