"""Publish original RFC peaks with a capacity-truncated hierarchy of canonical groups."""

from dataclasses import dataclass
from functools import lru_cache

import banded_peak_log as native
from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import Directory


def _positive(x):
    return type(x) is int and x>0


def _budget(offset, remaining):
    # At 8*remaining even the first canonical subband occupies the entire remainder.
    stop=8*remaining
    return stop if offset>=(stop-1).bit_length() else 1<<offset


def capacity(rank, budget, limit):
    """Return min(capacity,limit) without constructing an uncapped exponential integer."""
    require(_positive(rank) and _positive(budget) and type(limit) is int and limit>=0,"invalid peak capacity")
    if not limit:
        return 0
    if rank==1 or budget<8:
        # Sub-8 budgets can occur only in the reduced-budget diagnostic profiles.
        return min(limit,max(1,budget//4))
    groups=budget//8
    offset=min(groups,limit)
    for _ in range(min(groups,limit-offset)):
        if offset==limit:
            break
        remaining=limit-offset
        offset+=capacity(rank-1,_budget(offset,remaining),remaining)
    return offset


@dataclass(frozen=True,slots=True)
class Band:
    start:int
    end:int
    children:tuple
    mask:int


class Schedule:
    def __init__(self, width, rank, budget, *, starts=None):
        self.width,self.rank=width,rank
        self.bands=[]
        self.parent=[]
        self.at_height=[None]*width
        def add(start,end,children):
            if len(children)==1:
                return children[0]
            index=len(self.bands)
            self.bands.append(Band(start,end,tuple(children),(1<<end)-(1<<start)))
            self.parent.append(None)
            for child in children:
                self.parent[child]=index
            if not children:
                self.at_height[start:end]=[index]*(end-start)
            return index
        def descend(start,r,b,limit):
            if r==1 or b<8:
                stop=start+min(limit,max(1,b//4))
                return add(start,stop,())
            groups=b//8
            used=min(groups,limit)
            children=[add(start,start+used,())]
            while len(children)<=groups and used<limit:
                remaining=limit-used
                child=descend(start+used,r-1,_budget(used,remaining),remaining)
                children.append(child)
                used=self.bands[child].end-start
            return add(start,start+used,children)
        if starts is None:
            self.root=descend(0,rank,budget,width)
        else:
            require(starts and starts[0]==0 and all(a<b for a,b in zip(starts,(*starts[1:],width))),
                    "unordered phase partition")
            self.root=add(0,width,[add(a,b,()) for a,b in zip(starts,(*starts[1:],width))])
        require(self.bands[self.root].end==width and all(v is not None for v in self.at_height),
                "hierarchy does not reach the current peak height")

    def combine(self, band, size, peaks, cached, join):
        p=self.bands[band]
        result=None
        if p.children:
            objects=(cached[c] for c in p.children if self.bands[c].mask&size)
        else:
            objects=(peaks[h] for h in range(p.start,p.end) if size&(1<<h))
        for older in objects:
            require(older is not None,"missing current native peak or group")
            result=older if result is None else join(older,result)
        return result

    def phase_folds(self):
        """Exact nonperfect native joins throughout all sizes with this bit length."""
        h=self.width-1
        work=0
        for p in self.bands:
            intervals=([(self.bands[c].start,self.bands[c].end) for c in p.children] if p.children else
                       [(j,j+1) for j in range(p.start,p.end)])
            for a,b in intervals:
                # No lower bit precedes the parent's bottom; a younger sibling
                # in this parent must be active, and the older child nonempty.
                increment=(1<<(h-p.start))-(1<<(h-a))
                work+=increment if b==self.width else increment-(increment>>(b-a))
        return work


def best_phase(width):
    """All fixed right-comb partitions in one phase, with its highest bit forced."""
    h=width-1
    n=1<<h
    costs=[0]
    predecessor=[]
    for b in range(1,width+1):
        def charge(a):
            if b==width:
                return (h-a)*(n>>(a+1))+n-(n>>a)
            length=b-a
            return length*(n>>(a+1))+n-(n>>length)-2*(n>>a)+2*(n>>b)
        price,a=min((costs[a]+charge(a),a) for a in range(b))
        costs.append(price)
        predecessor.append(a)
    starts=[]
    stop=width
    while stop:
        stop=predecessor[stop-1]
        starts.append(stop)
    return costs[-1],tuple(reversed(starts))


@dataclass(frozen=True)
class Layout:
    budget:int=256
    minimum_rank:int=1

    def __post_init__(self):
        require(type(self.budget) is int and self.budget>=24 and _positive(self.minimum_rank),
                "invalid public raw peak layout")

    @lru_cache(maxsize=8)
    def schedule(self,width):
        require(type(width) is int and 1<=width<=64,"raw peak height outside the existing 64-bit log ABI")
        rank=self.minimum_rank
        while capacity(rank,self.budget,width)<width:
            rank+=1
        return Schedule(width,rank,self.budget)

    def assemble(self,peaks,join):
        pairs=list(peaks)
        if not pairs:
            return None
        size=sum(w for w,_ in pairs)
        schedule=self.schedule(size.bit_length())
        leaves={w.bit_length()-1:v for w,v in pairs}
        cached=[]
        for i in range(len(schedule.bands)):
            cached.append(schedule.combine(i,size,leaves,cached,join))
        return cached[schedule.root]

    def tree(self,size):
        return native.shape(self,size)


@dataclass(frozen=True)
class TunedLayout(Layout):
    """At a power of two choose the cheaper complete coming phase without inspecting any raw records."""
    @lru_cache(maxsize=8)
    def schedule(self,width):
        original=super().schedule(width)
        best,starts=best_phase(width)
        if original.phase_folds()<=best:
            return original
        rank=1 if len(starts)==1 else 2
        return Schedule(width,rank,self.budget,starts=starts)


@dataclass(frozen=True)
class FixedPhaseLayout(Layout):
    """Independent control restricted to its cheapest fixed right-comb partition at every phase."""
    @lru_cache(maxsize=8)
    def schedule(self,width):
        require(type(width) is int and 1<=width<=64,"unsupported original log height")
        _,starts=best_phase(width)
        return Schedule(width,1 if len(starts)==1 else 2,self.budget,starts=starts)


class Log(native.Log):
    """Retain the perfect intervals for native historical proofs. Other group state is current only."""
    def __init__(self,layout=Layout(),*,domain=TreeHash):
        self.layout,self.domain=layout,domain
        self.tree=Directory(domain,True)
        self.root=domain.empty
        self.current=None
        self.cached=[]

    def append(self,raw):
        require(type(raw) is bytes and self.tree.count<(1<<64)-1,"invalid original record or native log size")
        self.tree.append_leaf(self.domain.leaf(raw))
        size=self.tree.count
        width=size.bit_length()
        if self.current is None or self.current.width!=width:
            require(size.bit_count()==1,"new highest peak appears away from a power of two")
            self.current=self.layout.schedule(width)
            self.cached=[None]*len(self.current.bands)
        h=(size&-size).bit_length()-1
        index=self.current.at_height[h]
        # All lower bits are now zero. Their old cached values remain invisible until
        # they become live again, when their own carry path refreshes them first.
        while index is not None:
            self.cached[index]=self.current.combine(index,size,self.tree.peaks,self.cached,self.domain.join)
            index=self.current.parent[index]
        self.root=self.cached[self.current.root]
        return self.root
