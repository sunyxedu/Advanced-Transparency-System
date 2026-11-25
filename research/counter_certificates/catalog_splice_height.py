"""Minimize the number of source subtrees in a sorted merge with a hard lookup-height bound."""

from collections import defaultdict
from dataclasses import dataclass

from ordered_catalog_splice import aligned_end, assemble, coarsest
from packed_digit_runs import require


def endpoint(pieces):
    used = 0
    for _,v in pieces:
        used = aligned_end(used,v.head.height)
    return used


def exact_fit(pieces,*,on_split=None):
    """With zero unused leaf capacity the root must be perfect and every piece rank-aligned."""
    at = 0
    result = []
    stack = list(reversed(pieces))
    while stack:
        side,v = stack.pop()
        width = 1 << v.head.height
        if v.head.n == width and not at%width:
            at += width
            result.append((side,v))
        else:
            require(v.left is not None, 'unaligned singleton')
            if on_split is not None:
                on_split(v)
            stack.extend(((side,v.right),(side,v.left)))
    return result


@dataclass(frozen=True,slots=True)
class Choice:
    count: int
    piece: object
    before: object


def cheapest(left,right,height):
    """Any feasible cover refines coarsest. A DAG edge keeps one old node in one aligned slot."""
    base = coarsest(left,right)
    n = sum(v.head.n for _,v in base)
    require(type(height) is int and height >= 0 and (max(0,n-1)).bit_length() <= height,
            'requested height cannot hold original rows')
    extent = endpoint(base)
    if (max(0,extent-1)).bit_length() <= height:
        return base
    limit = 1 << height
    if limit == n:
        return exact_fit(base)
    choices = defaultdict(list)
    first = 0
    for side,root in base:
        stack = [(root,first)]
        first += root.head.n
        while stack:
            v,i = stack.pop()
            choices[i].append((side,v))
            if v.left is not None:
                stack.extend(((v.right,i+v.left.head.n),(v.left,i)))
    states = {0:{0:Choice(0,None,None)}}
    for i in range(n):
        if i not in states:
            continue
        best = n+1
        for used,prev in sorted(states.pop(i).items()):
            if prev.count >= best:
                continue
            best = prev.count
            for side,v in choices[i]:
                if v.head.height > height:
                    continue
                stop = i+v.head.n
                end = aligned_end(used,v.head.height)
                if end+n-stop > limit:
                    continue
                row = states.setdefault(stop,{})
                if end not in row or prev.count+1 < row[end].count:
                    row[end] = Choice(prev.count+1,(side,v),prev)
    current = min(states[n].values(),key=lambda x:x.count)
    path = []
    while current.piece is not None:
        path.append(current.piece)
        current = current.before
    path.reverse()
    require(assemble([v for _,v in path]).head.height <= height, 'infeasible selected native shape')
    return path
