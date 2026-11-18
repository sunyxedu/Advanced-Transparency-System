"""Exact dyadic temporal radices for a fixed number of searchable sorted-run scales."""

from collections import deque
from dataclasses import dataclass

from packed_digit_runs import require


@dataclass(frozen=True, slots=True)
class Line:
    slope: int
    intercept: int
    start: int

    def at(self,x):
        return self.slope*x+self.intercept


def optimal(log_capacity, scales):
    """Minimize the exact extreme-key row/sibling count. Scale slopes to use integer comparisons."""
    h = log_capacity
    require(type(h) is int and type(scales) is int and 1 <= scales <= h,"invalid packet scales")
    unit = 1 << h
    prev = {0:0}
    parents = []
    for layer in range(1,scales+1):
        current,parent,lines = {},{},deque()
        for end in range(layer,h-scales+layer+1):
            k = end-1
            if k in prev:
                new = Line((1+k) << (h-k),(prev[k]-1-k)*unit,k)
                if lines and lines[-1].slope == new.slope:
                    if lines[-1].intercept <= new.intercept:
                        new = None
                    else:
                        lines.pop()
                if new is not None:
                    while len(lines)>=2:
                        a,b = lines[-2],lines[-1]
                        if (b.intercept-a.intercept)*(b.slope-new.slope) < (
                                new.intercept-b.intercept)*(a.slope-b.slope):
                            break
                        lines.pop()
                    lines.append(new)
            x = 1 << end
            while len(lines)>=2 and lines[1].at(x) <= lines[0].at(x):
                lines.popleft()
            best = lines[0]
            current[end] = best.at(x)//unit
            parent[end] = best.start
        prev = current
        parents.append(parent)
    bases,end = [],h
    for parent in reversed(parents):
        k = parent[end]
        bases.append(1 << (end-k))
        end = k
    return prev[h],tuple(reversed(bases))
