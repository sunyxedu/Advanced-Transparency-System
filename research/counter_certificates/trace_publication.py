"""Optimal bounded-gap calendars for weighted, shareable objects touched by actual append-only records."""

from dataclasses import dataclass
from fractions import Fraction
from math import comb
from types import SimpleNamespace

from packed_digit_runs import require
from terminal_bucket_log import partition


class WindowMin:
    def __init__(self,capacity):
        self.size=1 << (capacity-1).bit_length()
        self.best=[None]*(2*self.size)
        self.lazy=[0]*(2*self.size)

    def shift(self,i,delta):
        v=self.best[i]
        if v is not None:
            self.best[i]=(v[0]+delta,v[1],v[2])
            self.lazy[i]+=delta

    def down(self,i):
        delta=self.lazy[i]
        if delta:
            self.shift(2*i,delta)
            self.shift(2*i+1,delta)
            self.lazy[i]=0

    def up(self,i):
        a,b=self.best[2*i:2*i+2]
        self.best[i]=b if a is None else a if b is None else min(a,b)

    def put(self,pos,value):
        def visit(i,start,stop):
            if stop == start+1:
                self.best[i],self.lazy[i]=value,0
                return
            self.down(i)
            mid=(start+stop)//2
            if pos < mid:
                visit(2*i,start,mid)
            else:
                visit(2*i+1,mid,stop)
            self.up(i)
        visit(1,0,self.size)

    def add(self,low,high,delta):
        def visit(i,start,stop):
            if high<=start or stop<=low:
                return
            if low<=start and stop<=high:
                self.shift(i,delta)
                return
            self.down(i)
            mid=(start+stop)//2
            visit(2*i,start,mid)
            visit(2*i+1,mid,stop)
            self.up(i)
        if low < high and delta:
            visit(1,0,self.size)


@dataclass(frozen=True,slots=True)
class Plan:
    price:int
    cuts:tuple


def perfect(n):
    return n-n.bit_count()


def reverse_rank_batch_nodes(start, stop):
    """New explicit Patricia nodes on a complete rank grid appended in bit-reversed order."""
    if type(start) is not int or type(stop) is not int or not 0 <= start <= stop:
        raise ValueError("invalid append interval")
    count = stop-start
    if not count:
        return 0
    work = count
    period = 1
    while period < stop:
        # A residue r forks once ordinal r+period exists. Each residue
        # touched in this batch appears in its last min(count, period) rows.
        forks = min(period, stop-period)
        begin = stop-min(count, period)
        turns, tail = divmod(stop, period)
        old_turns, old_tail = divmod(begin, period)
        work += (turns-old_turns)*forks + min(tail, forks)-min(old_tail, forks)
        period *= 2
    return work


def solve(events, weights, gap, *, start=0, per_cut=0, raw=0, floors=None):
    require(all(type(v) is int and v>=0 for v in weights),"invalid object weights")
    def changes():
        last=[-1]*len(weights)
        for i,objects in enumerate(events):
            row=[]
            for v in objects:
                require(type(v) is int and 0 <= v < len(weights),"unknown calendar object")
                if last[v]!=i:
                    row.append((last[v]+1,weights[v]))
                    last[v]=i
            yield row
    return solve_changes(changes(),len(events),gap,start=start,per_cut=per_cut,raw=raw,floors=floors)


def solve_changes(changes, count, gap, *, start=0, per_cut=0, raw=0, floors=None):
    """Each pair (lo, weight) adds weight to the current candidate suffix starting at lo."""
    require(type(gap) is int and gap>0 and type(start) is int and start>=0 and
            all(type(v) is int and v>=0 for v in (count,per_cut,raw)), "invalid calendar costs")
    bounds=iter(floors) if floors is not None else None
    end=object()
    gap=max(1,min(count,gap))
    tree=WindowMin(gap)
    prior=[None]
    best=cuts=0
    previous_floor=0
    for i, row in enumerate(changes):
        require(i<count,"extra calendar updates")
        floor=max(0,i-gap+1)
        if bounds is not None:
            limit=next(bounds,None)
            require(type(limit) is int and previous_floor<=limit<=i and floor<=limit,
                    "invalid advancing calendar lower bound")
            for expired in range(max(previous_floor,floor),limit):
                tree.put(expired%gap,None)
            previous_floor=floor=limit
        tree.put(i%gap,(best,cuts,i))
        for lo,price in row:
            require(type(lo) is int and 0<=lo<=i and type(price) is int and price>=0,"invalid calendar increment")
            lo=max(floor,lo)
            if lo//gap == i//gap:
                tree.add(lo%gap,i%gap+1,price)
            else:
                tree.add(lo%gap,gap,price)
                tree.add(0,i%gap+1,price)
        score,old_cuts,parent=tree.best[1]
        prior.append(parent)
        best=score+per_cut+raw*((start+i+1).bit_count()-1)
        cuts=old_cuts+1
    if bounds is not None:
        require(next(bounds,end) is end,"extra calendar lower bounds")
    require(len(prior)==count+1,"missing calendar updates")
    result=[]
    j=count
    while j:
        result.append(j)
        j=prior[j]
    return Plan(best+raw*(perfect(start+count)-perfect(start)),tuple(reversed(result)))


def price(events,weights,cuts,*,start=0,per_cut=0,raw=0):
    i=0
    bill=raw*(perfect(start+len(events))-perfect(start))
    for t in cuts:
        require(i<t<=len(events),"bad calendar endpoint")
        touched={v for row in events[i:t] for v in row}
        bill+=sum(weights[v] for v in touched)+per_cut+raw*((start+t).bit_count()-1)
        i=t
    require(i==len(events),"missing final calendar endpoint")
    return bill


class PatriciaEvents:
    def __init__(self,records,width=256):
        first={}
        for i,keys in enumerate(records):
            for k in keys:
                if k not in first:
                    first[k]=i
        self.leaves={}
        self.parent=[]
        self.birth=[]
        self.is_leaf=[]
        self.level=[]
        self.gaps=[None]*max(0,len(first)-1)
        if not first:
            return
        keys=sorted(first)
        require(type(width) is int and width > 0 and all(type(k) is int and 0 <= k < 1 << width for k in keys),
                "invalid calendar key width")
        p=SimpleNamespace(depth=width,bits=1)
        root=partition(p,[(k,None) for k in keys])
        stack=[(root,None)]
        earliest=[]
        while stack:
            node,parent=stack.pop()
            index=len(self.parent)
            self.parent.append(parent)
            self.birth.append(None)
            earliest.append(None)
            self.is_leaf.append(node.level is None)
            self.level.append(width if node.level is None else node.level)
            if node.level is None:
                key=keys[node.first]
                self.leaves[key]=index
                self.birth[index]=earliest[index]=first[key]
            else:
                left,right=node.children
                self.gaps[right.first-1]=index
                stack.extend(((right,index),(left,index)))
        for i in reversed(range(1,len(self.parent))):
            parent=self.parent[i]
            t=earliest[i]
            if earliest[parent] is None:
                earliest[parent]=self.birth[parent]=t
            else:
                earliest[parent]=min(earliest[parent],t)
                self.birth[parent]=max(self.birth[parent],t)

    def at(self,position,keys):
        seen, changed = set(),[]
        for key in keys:
            at=self.leaves[key]
            while at is not None and at not in seen:
                seen.add(at)
                if self.birth[at]<=position:
                    changed.append(at)
                at=self.parent[at]
        return tuple(changed)

    def expected_batch_nodes(self, count):
        """New leaf and branch digests if a uniform subset of the final keys just arrived."""
        size = len(self.leaves)
        if type(count) is not int or not 0 <= count <= size:
            raise ValueError("batch exceeds the number of distinct final keys")
        if count == 0:
            return Fraction(0)
        subsets = comb(size, count)
        hits = count*subsets
        mass = [int(leaf) for leaf in self.is_leaf]
        for node in reversed(range(len(mass))):
            if not self.is_leaf[node]:
                hits += subsets-comb(size-mass[node], count)
            parent = self.parent[node]
            if parent is not None:
                mass[parent] += mass[node]
        return Fraction(hits, subsets)
