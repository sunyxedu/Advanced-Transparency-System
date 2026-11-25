"""Rank slices over a verified historical response, with one copy of each genuine raw payload."""

from bisect import bisect_right
from collections import defaultdict
from collections.abc import Sequence
from operator import index
from types import MappingProxyType

from packed_digit_runs import require


class RawSlice(Sequence):
    def __init__(self, positions, values, first, end):
        self.positions, self.values, self.first, self.end = positions,values,first,end

    def __len__(self):
        return self.end-self.first

    def __iter__(self):
        for i in range(self.first,self.end):
            p = self.positions[i]
            yield p,self.values[p]

    def __getitem__(self, position):
        if isinstance(position,slice):
            return tuple(self[i] for i in range(*position.indices(len(self))))
        i = index(position)
        if i < 0:
            i += len(self)
        if not 0 <= i < len(self):
            raise IndexError('window entry outside returned range')
        p = self.positions[self.first+i]
        return p,self.values[p]


class WindowBatch(Sequence):
    def __init__(self, columns, payloads, spans):
        self.columns, self.payloads, self.spans = MappingProxyType(columns),MappingProxyType(payloads),spans

    def __len__(self):
        return len(self.spans)

    def __getitem__(self, which):
        if isinstance(which,slice):
            return tuple(self[i] for i in range(*which.indices(len(self))))
        key,a,b = self.spans[which]
        return RawSlice(self.columns[key],self.payloads,a,b)


def compile_windows(covers, requests):
    # Validate each query's completeness range before the returned rows are compacted or shared.
    spans = []
    by_key = defaultdict(list)
    for _,_,_,key,lo,hi,last,_ in requests:
        a,b = covers[key].bounds(lo,hi,last)
        spans.append((key,a,b))
        if a < b:
            by_key[key].append((a,b))
    columns, values, maps = {},{},{}
    for key,cover in covers.items():
        intervals = []
        for a,b in sorted(set(by_key[key])):
            if intervals and intervals[-1][1] >= a:
                intervals[-1] = intervals[-1][0],max(b,intervals[-1][1])
            else:
                intervals.append((a,b))
        starts, shifts, out = [],[],[]
        for a,b in intervals:
            starts.append(a)
            shifts.append(len(out)-a)
            for i in range(a,b):
                p = cover.positions[i]
                raw = cover.values[p]
                require(values.setdefault(p,raw) == raw, 'different original record at one position')
                out.append(p)
        maps[key] = starts,shifts
        columns[key] = tuple(out)
    for i,(key,a,b) in enumerate(spans):
        if a == b:
            spans[i] = key,0,0
        else:
            starts,shifts = maps[key]
            shift = shifts[bisect_right(starts,a)-1]
            spans[i] = key,a+shift,b+shift
    return WindowBatch(columns,values,tuple(spans))
