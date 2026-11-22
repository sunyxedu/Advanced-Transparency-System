"""Shape-independent finite lower certificates for any insertion-only sequence of sorted Merkle snapshots."""

from bisect import bisect_left
from math import gcd

from packed_digit_runs import require


def maximum_lifetimes(snapshots):
    """L[s] is the longest run of releases admitting an unchanged consecutive sequence of s original leaves."""
    need = len(snapshots[-1]) if snapshots else 0
    bound = [0]*(need+1)
    additions = []
    last = set()
    for rows in snapshots:
        current = set(rows)
        require(len(rows)==len(current) and list(rows)==sorted(current) and last<=current,
                "expected sorted distinct insert-only snapshot payloads")
        additions.append(current-last)
        last=current
    for first, earlier in enumerate(snapshots):
        n=len(earlier)
        if not n:
            continue
        cuts={0,n}
        for end in range(first,len(snapshots)):
            if end>first:
                cuts.update(bisect_left(earlier,key) for key in additions[end])
            marks=sorted(cuts)
            longest=max(y-x for x,y in zip(marks,marks[1:]))
            bound[longest]=max(bound[longest],end-first+1)
    for s in range(need-1,0,-1):
        bound[s]=max(bound[s],bound[s+1])
    return bound


def tree_minima(n,contribution):
    """The minimum of the sum of size-only internal tolls over all n-leaf ordered full binary trees."""
    costs=[0]*(n+1)
    for s in range(2,n+1):
        costs[s]=contribution[s]+min(costs[i]+costs[s-i] for i in range(1,s//2+1))
    return costs


def distinct_join_lower(snapshots,*,free_through=1):
    """A rational certificate lower-bounds the number of distinct joins across independently chosen trees."""
    require(type(free_through) is int and free_through>=1,"invalid uncharged subtree range")
    lives=maximum_lifetimes(snapshots)
    if len(lives)<=1:
        return dict(minimum_distinct=0,denominator=1,numerator=0,lifetimes=lives)
    denominator=1
    for duration in lives[free_through+1:]:
        denominator=denominator*duration//gcd(denominator,duration)
    weights=[0 if s<=free_through else denominator//lives[s] for s in range(len(lives))]
    lower=tree_minima(len(snapshots[-1]),weights)
    numerator=sum(lower[len(row)] for row in snapshots)
    rational_ceiling=(numerator+denominator-1)//denominator
    final_tree=(len(snapshots[-1])+free_through-1)//free_through-1
    return dict(minimum_distinct=max(rational_ceiling,final_tree),denominator=denominator,
                numerator=numerator,final_tree_lower=final_tree,lifetimes=lives)
