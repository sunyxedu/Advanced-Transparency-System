"""Optimal extra nonperfect right-suffix storage across old RFC occurrence trees with movable guards."""

from bisect import bisect_right
from dataclasses import dataclass
from functools import lru_cache
from itertools import accumulate

from ct_cold_disclosure import TreeHash
from single_successor_index import point_sections


@dataclass(frozen=True)
class Schedule:
    widths: tuple
    starts: tuple
    depths: tuple
    sites: tuple
    licensed: tuple

    def allows(self, rank):
        if not self.starts or not 0 <= rank < self.starts[-1]+self.widths[-1]:
            raise ValueError('rank outside historical occurrence window')
        return self.licensed[bisect_right(self.starts,rank)-1]


def schedule(n, extra, joins):
    if any(type(i) is not int or i < 0 for i in (n,extra,joins)):
        raise ValueError('invalid old-source dimensions')
    widths = tuple(1 << i for i in reversed(range(n.bit_length())) if n & (1 << i))
    starts = tuple(accumulate((0,*widths)))[:-1]
    depths = tuple(max(0,len(widths)-2-j) for j in range(len(widths)))
    forced = [d for w,d in zip(widths,depths) if w > extra and d > joins]
    # Cover forced depths in decreasing order. The lowest possible last site also reaches most small peaks.
    sites = []
    if forced:
        d = forced[0]
        while d >= forced[-1]:
            sites.append(max(1,d-joins))
            d -= joins+1
    sites.reverse()

    def covered(d):
        i = bisect_right(sites,d)
        return d - (sites[i-1] if i else 0) <= joins

    missing = [(w,d) for w,d in zip(widths,depths) if not covered(d)]
    if sum(w for w,_ in missing) > extra:
        sites = sorted([missing[0][1],*sites])
    licensed = tuple(map(covered,depths))
    assert sum(w for w,good in zip(widths,licensed) if not good) <= extra
    return Schedule(widths,starts,depths,tuple(sites),licensed)


class HistoricalPaths:
    """The callback exposes aligned perfect nodes only; all other values come from the retained suffix list."""
    def __init__(self, calendar, extra, joins, perfect, *, saved=None, planner=schedule):
        self.perfect = perfect
        self.calendar = frozenset(calendar)
        self._schedule = lru_cache(maxsize=8)(lambda n:planner(n,extra,joins))
        self.saved = {}
        self.joins = joins
        at = 0
        if saved is not None and type(saved) is not bytes:
            raise ValueError('invalid historical suffix store')
        for n in sorted(self.calendar):
            state = self.plan(n)
            if not state.sites:
                continue
            if saved is not None:
                for d in state.sites:
                    h = saved[at:at+32]
                    if len(h)!=32:
                        raise ValueError('truncated historical suffix store')
                    self.saved[n,d] = h
                    at += 32
                continue
            v = perfect(state.starts[-1],state.widths[-1])
            for depth in range(1,max(state.sites)+1):
                j = len(state.widths)-1-depth
                v = TreeHash.join(perfect(state.starts[j],state.widths[j]),v)
                if depth in state.sites:
                    self.saved[n,depth] = v
        if saved is not None and at != len(saved):
            raise ValueError('unused historical suffix bytes')

    def dump(self):
        return b''.join(self.saved[k] for k in sorted(self.saved))

    def plan(self,n):
        if n not in self.calendar:
            raise ValueError('unknown historical occurrence count')
        return self._schedule(n)

    def at(self,n,pos):
        s = self.plan(n)
        if not s.allows(pos):
            raise ValueError('this stop has no historical path within the join budget')
        output = []
        work = 0
        for a,w,_ in point_sections(n,pos):
            if w & (w-1) == 0:
                output.append(self.perfect(a,w))
                continue
            assert a+w == n
            target = w.bit_count()-1
            idx = bisect_right(s.sites,target)
            base = s.sites[idx-1] if idx else 0
            value = self.saved[n,base] if base else self.perfect(s.starts[-1],s.widths[-1])
            for depth in range(base+1,target+1):
                j = len(s.widths)-1-depth
                value = TreeHash.join(self.perfect(s.starts[j],s.widths[j]),value)
                work += 1
            output.append(value)
        assert work <= self.joins
        return tuple(output),work
