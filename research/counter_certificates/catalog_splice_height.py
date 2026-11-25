"""Minimize the number of source subtrees in a sorted merge with a hard lookup-height bound."""

from collections import defaultdict
from dataclasses import dataclass

from ordered_catalog_splice import aligned_end, coarsest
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


def cursor_frontier(base,n,height):
    """A prefix state keeps each undominated pair of cursor and paid word count."""
    limit = 1 << height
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
    return min(states[n].values(),key=lambda x:x.count)


def split_frontier(base,n,height,budget):
    """At exact split cost keep only the earliest aligned end at each actual source prefix."""
    incoming = defaultdict(list)
    possible = []
    place = 0
    for side,root in base:
        ends = set()
        stack = [(root,place,0,0)]
        place += root.head.n
        while stack:
            v,i,left_steps,depth = stack.pop()
            if v.head.height <= height:
                stop = i+v.head.n
                incoming[stop].append((i,left_steps,side,v))
                ends.add(stop)
            if depth < budget and v.left is not None:
                stack.append((v.right,i+v.left.head.n,0,depth+1))
                stack.append((v.left,i,left_steps+1,depth+1))
        # The next old piece starts at this piece's last end; its first end is strictly later.
        possible.extend(sorted(ends))
    limit = 1 << height
    tables = []
    for cost in range(budget+1):
        row = {0:(0,None)} if cost == 0 else {}
        tables.append(row)
        for stop in possible:
            best = None
            for i,d,side,v in incoming[stop]:
                if d > cost or i not in tables[cost-d]:
                    continue
                start,previous = tables[cost-d][i]
                end = aligned_end(start,v.head.height)
                if end+n-stop <= limit and (best is None or end < best[0]):
                    best = end,Choice(cost,(side,v),previous)
            if best is not None:
                row[stop] = best
        if n in row:
            return row[n][1]
    return None


def path_from_choice(current,height):
    path = []
    while current is not None and current.piece is not None:
        path.append(current.piece)
        current = current.before
    path.reverse()
    require((endpoint(path)-1).bit_length() <= height, 'infeasible selected native shape')
    return path


def try_refine_height(base,height,max_extra):
    """Return a minimum-cost feasible cut within the fixed split budget, or None."""
    require(type(height) is int and height >= 0 and type(max_extra) is int and max_extra >= 0,
            'invalid height or split budget')
    if endpoint(base) <= 1 << height:
        return base
    n = sum(v.head.n for _,v in base)
    maximum = min(n-len(base),max_extra)
    budget = 1
    while maximum:
        trial = min(budget,maximum)
        choice = split_frontier(base,n,height,trial)
        if choice is not None:
            return path_from_choice(choice,height)
        if trial == maximum:
            break
        budget *= 2
    return None


def refine_height(base,height):
    """Solve for arbitrary proven base pieces, including fresh individual source rows."""
    n = sum(v.head.n for _,v in base)
    require(type(height) is int and height >= 0 and (max(0,n-1)).bit_length() <= height,
            'requested height cannot hold original rows')
    extent = endpoint(base)
    if (max(0,extent-1)).bit_length() <= height:
        return base
    limit = 1 << height
    if limit == n:
        return exact_fit(base)
    threshold = min(n-len(base),limit-n)
    budget = 1
    while True:
        current = split_frontier(base,n,height,min(budget,threshold))
        if current is not None:
            break
        if budget >= threshold:
            current = cursor_frontier(base,n,height)
            break
        budget *= 2
    return path_from_choice(current,height)


def cheapest(left,right,height):
    """Any feasible two-source cover refines their coarsest certified sorted pieces."""
    return refine_height(coarsest(left,right),height)
