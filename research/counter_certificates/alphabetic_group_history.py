"""Compose immutable source occurrence groups at the earliest aligned slots for their authenticated heights."""

from functools import lru_cache

from ackermann_peak_log import Schedule, capacity
import nested_postings as hist
from packed_digit_runs import require


@lru_cache(maxsize=80)
def diagonal(width):
    # The virtual coordinates can use two more bits than the physical record positions.
    rank=1
    while capacity(rank,32,width)<width:
        rank+=1
    return Schedule(width,rank,32)


class History:
    """An append-only outer tree. Its source nodes and their native hash equations remain intact."""
    def __init__(self,join=hist.Node.branch,*,schedule=None):
        self.join=join
        self.layout=schedule
        self.size=0
        self.peaks={}
        self.plan=None
        self.cached=[]
        self.joins=0
        self.publication_joins=0
        self.groups=0
        self.published_size=0
        self.published=None

    def _merge(self,left,right):
        self.joins+=1
        return self.join(left,right)

    def _head_join(self,left,right):
        self.publication_joins+=1
        return self.join(left,right)

    def _push(self,h,node):
        end=self.size+(1<<h)
        while self.size>>h & 1:
            node=self._merge(self.peaks.pop(h),node)
            h+=1
        self.peaks[h]=node
        self.size=end
        if self.layout is None:
            return
        plan=self.layout(end.bit_length())
        if self.plan is not plan:
            self.plan=plan
            self.cached=[None]*len(plan.bands)
            for j,band in enumerate(plan.bands):
                if band.mask & end:
                    self.cached[j]=plan.combine(j,end,self.peaks,self.cached,self._head_join)
        else:
            j=plan.at_height[h]
            while j is not None:
                self.cached[j]=plan.combine(j,end,self.peaks,self.cached,self._head_join)
                j=plan.parent[j]

    def append(self,node,height):
        """Height must come from the agreed source format or an independently authenticated fact."""
        require(type(height) is int and height>=0,"invalid original group height")
        width=1<<height
        low=self.size & (width-1)
        if low:
            residual=low
            tail=None
            while residual:
                bit=residual & -residual
                peak=self.peaks.pop(bit.bit_length()-1)
                tail=peak if tail is None else self._merge(peak,tail)
                residual-=bit
            self.size-=low
            self._push(height,tail)
        self._push(height,node)
        self.groups+=1

    def add_occurrences(self,node):
        count=node.ref.count
        require(type(count) is int and count>0,"empty original occurrence group")
        self.append(node,(count-1).bit_length())

    def root(self):
        if self.layout is not None:
            return self.cached[self.plan.root] if self.plan is not None else None
        if self.published_size==self.size:
            return self.published
        tail=None
        bits=self.size
        while bits:
            bit=bits & -bits
            peak=self.peaks[bit.bit_length()-1]
            tail=peak if tail is None else self._head_join(peak,tail)
            bits-=bit
        self.published_size,self.published=self.size,tail
        return self.published
