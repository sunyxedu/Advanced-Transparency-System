"""Shape-independent finite lower bounds for historical direct-hash storage at a bounded cold proof cost."""

from functools import lru_cache
from math import lcm

from sorted_snapshot_lifetime import maximum_lifetimes


def tree_potential(weights,price):
    """beta is the number of external future paths accepting this subtree as a sibling operand."""
    @lru_cache(None)
    def best(n,beta):
        if n==1:
            return 0
        stored=min(best(a,n-a)+best(n-a,a) for a in range(1,n//2+1))
        missing=min(best(a,n-a+beta)+best(n-a,a+beta) for a in range(1,n//2+1))
        return min(weights[n]+stored,beta*price+missing)
    return best


def bounds(snapshots,free_sizes,budgets,denominators):
    lives=maximum_lifetimes(snapshots)
    scale=lcm(*[v for n,v in enumerate(lives) if n>1 and n not in free_sizes])
    prices=[0 if n<=1 or n in free_sizes else scale//v for n,v in enumerate(lives)]
    answers={t:[(0,1)]*len(snapshots) for t in budgets}
    for q in denominators:
        # Each public release can use a separately chosen exact multiplier 1/q.
        cost=tree_potential([p*q for p in prices],scale)
        for i,rows in enumerate(snapshots):
            n=len(rows)
            optimal=cost(n,0) if n else 0
            for t in budgets:
                numerator=optimal-scale*n*t
                prior,den=answers[t][i]
                if numerator*den>prior*scale*q:
                    answers[t][i]=(numerator,scale*q)
        cost.cache_clear()
    from fractions import Fraction
    result={}
    for t,choices in answers.items():
        total=sum((Fraction(a,b) for a,b in choices),Fraction())
        result[t]=dict(minimum_distinct_stored=-(-total.numerator//total.denominator),
                       numerator=total.numerator,denominator=total.denominator,
                       per_release=[[a,b] for a,b in choices])
    return result


def local_budget(weights,limit):
    """Exact minimum weighted cache for one unknown binary shape with a worst-leaf cold-work limit."""
    if limit<0:
        raise ValueError("negative native proof allowance")
    maximum=len(weights)-1
    # A triple gives cost to recompute the subtree root, worst sibling workload inside, and archive weight.
    child={1:[(0,0,0)]}
    roots=[0]*(maximum+1)
    for n in range(2,maximum+1):
        states={}
        head=None
        for a in range(1,n//2+1):
            for u,lu,cu in child[a]:
                for v,lv,cv in child[n-a]:
                    work=max(lu+v,lv+u)
                    if work>limit:
                        continue
                    value=cu+cv
                    head=value if head is None else min(head,value)
                    key=(0,work)
                    saved=value+weights[n]
                    states[key]=min(states.get(key,saved),saved)
                    rec=1+u+v
                    if rec<=limit:
                        key=(rec,work)
                        states[key]=min(states.get(key,value),value)
        assert head is not None
        roots[n]=head
        # In increasing fresh and worst-internal work, keep only entries improving the cost so far.
        prev=[None]*(limit+1)
        best=[]
        for (u,w),v in sorted(states.items()):
            if prev[w] is not None and prev[w]<=v:
                continue
            best.append((u,w,v))
            for t in range(w,limit+1):
                if prev[t] is None or v<prev[t]:
                    prev[t]=v
        child[n]=best
    return roots


def worst_case_bounds(snapshots,free_sizes,budgets):
    lives=maximum_lifetimes(snapshots)
    scale=lcm(*[d for n,d in enumerate(lives) if n>1 and n not in free_sizes])
    weights=[0 if n<=1 or n in free_sizes else scale//v for n,v in enumerate(lives)]
    result={}
    for t in budgets:
        best=local_budget(weights,t)
        numerator=sum(best[len(snapshot)] for snapshot in snapshots)
        result[t]=dict(minimum_distinct_stored=-(-numerator//scale),numerator=numerator,denominator=scale)
    return result
