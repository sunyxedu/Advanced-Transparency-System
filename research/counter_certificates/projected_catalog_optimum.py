"""Optimize a single ordered partition for all the dyadic historical catalogues it induces."""

from bisect import insort
from functools import cache

from packed_digit_runs import require


def costs(by_time, first, last):
    """One range increment per genuine fork of the chronological tree restricted to these ranks."""
    difference = [0]*(last-first+1)
    extrema, boundaries = [],[]
    def join():
        b = extrema.pop()
        a = extrema.pop()
        low,high = min(a[0],b[0]),max(a[1],b[1])
        difference[low-first] += 1
        difference[high-first] -= 1
        extrema.append((low,high))
    previous = None
    for position,rank in by_time:
        if previous is not None:
            h = (position^previous).bit_length()
            while boundaries and boundaries[-1] < h:
                boundaries.pop()
                join()
            boundaries.append(h)
        extrema.append((rank,rank))
        previous = position
    while len(extrema) > 1:
        join()
    total = 0
    for increment in difference[:-1]:
        total += increment
        yield total


def fit(temporal_ranks, max_height=None):
    """Return the exact minimal materialized proper count among all projected alphabetic layouts."""
    n = len(temporal_ranks)
    require(n and not n&(n-1) and sorted(temporal_ranks) == list(range(n)),
            'expected a complete time horizon and one distinct occurrence rank per time')
    if max_height is not None:
        require(type(max_height) is int and max_height >= (n-1).bit_length(), 'infeasible final lookup height')
    position = [0]*n
    for t,i in enumerate(temporal_ranks):
        position[i] = t
    opt, choice = {},{}
    for first in reversed(range(n)):
        items = [(position[first],first)]
        opt[first,first] = [0] if max_height is None else [0]*(max_height+1)
        for last in range(first+1,n):
            insort(items,(position[last],last))
            tariffs = list(costs(items,first,last))
            solutions = []
            for h in ([None] if max_height is None else range(max_height+1)):
                if h is not None and (last-first).bit_length() > h:
                    solutions.append(float('inf'))
                    continue
                prev = 0 if h is None else h-1
                amount,k = min((opt[first,k][prev]+opt[k+1,last][prev]+tariffs[k-first],k)
                               for k in range(first,last))
                solutions.append(amount)
                choice[first,last,h] = k
            opt[first,last] = solutions
    def tree(i,j,h):
        if i == j:
            return i
        k = choice[i,j,h]
        nxt = None if h is None else h-1
        return tree(i,k,nxt),tree(k+1,j,nxt)
    return opt[0,n-1][-1],tree(0,n-1,max_height)


def sequences(order):
    s = 2
    while s <= len(order):
        for i in range(0,len(order),s):
            yield tuple(sorted(order[i:i+s]))
        s *= 2


def project(tree,keep):
    if isinstance(tree,int):
        return tree if tree in keep else None
    a,b = (project(x,keep) for x in tree)
    if a is None:
        return b
    if b is None:
        return a
    return a,b


def terms(tree):
    if isinstance(tree,int):
        return set()
    a,b = tree
    return {tree} | terms(a) | terms(b)


def measured(tree,order):
    result = set()
    for seq in sequences(order):
        result.update(terms(project(tree,set(seq))))
    return len(result)


@cache
def families(seq):
    """Small exact nonprojective control. Store supports, allowing one consistent derivation per support."""
    if len(seq) == 1:
        return (frozenset(),)
    return tuple(a|b|{seq} for k in range(1,len(seq))
                 for a in families(seq[:k]) for b in families(seq[k:]))


def unrestricted(order):
    """Enumerate all root grammars. Exact for this finite full-materialization problem."""
    roots = list(sequences(order))
    best = sum(len(x)-1 for x in roots)
    seen = set()
    def visit(i,current):
        nonlocal best
        if len(current) >= best:
            return
        if i == len(roots):
            best = len(current)
            return
        if (i,current) in seen:
            return
        seen.add((i,current))
        for more in families(roots[i]):
            visit(i+1,current|more)
    visit(0,frozenset())
    return best
