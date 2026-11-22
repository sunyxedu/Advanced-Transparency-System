"""Exact leaf capacity for a bound on the union of two adjacent native opening paths."""

from functools import lru_cache


@lru_cache(None)
def _state(budget,left,right):
    if min(budget,left,right)==0:
        return 1,0
    # One new root for all old gaps. Its own gap uses the two inward extreme paths.
    return max((capacity(budget-1,left-1,inner)+capacity(budget-1,budget-1-inner,right-1),inner)
               for inner in range(budget))


def capacity(budget,left=None,right=None):
    if type(budget) is not int or budget<0:
        raise ValueError("invalid adjacent-opening budget")
    left=budget if left is None else min(budget,left)
    right=budget if right is None else min(budget,right)
    if min(left,right)<0:
        raise ValueError("invalid extreme path length")
    return _state(budget,left,right)[0]


def minimum(leaves):
    if type(leaves) is not int or leaves<1:
        raise ValueError("a nonempty ordered tree is required")
    budget=(leaves-1).bit_length()
    while capacity(budget)<leaves:
        budget+=1
    return budget


def build(items,join):
    """Join the given ordered atoms into a one-gap optimal tree with no duplicated leaves."""
    n=len(items)
    budget=minimum(n)
    def visit(at,n,h,l,r):
        if n==1:
            return items[at]
        inner=_state(h,min(l,h),min(r,h))[1]
        # Every size up to a feasible capacity is obtained by contracting cherries.
        left=max(1,n-capacity(h-1,h-1-inner,r-1))
        return join(visit(at,left,h-1,l-1,inner),visit(at+left,n-left,h-1,h-1-inner,r-1))
    return visit(0,n,budget,budget,budget)
