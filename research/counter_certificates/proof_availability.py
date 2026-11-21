"""Choose the least expensive cold path among source and directory proofs already available at each raw checkpoint."""

from bisect import bisect_left
from dataclasses import dataclass
from itertools import accumulate

from packed_digit_runs import require


class Order:
    """Ordered set of completed directory epoch numbers."""
    def __init__(self,n):
        self.bit=[0]*(n+1)
        self.count=0

    def insert(self,index):
        i=index+1
        self.count+=1
        while i<len(self.bit):
            self.bit[i]+=1
            i+=i&-i

    def before(self,index):
        total=0
        while index:
            total+=self.bit[index]
            index-=index&-index
        return total

    def select(self,rank):
        require(1<=rank<=self.count,"invalid directory rank")
        step=1<<((len(self.bit)-1).bit_length()-1)
        i=0
        while step:
            j=i+step
            if j<len(self.bit) and self.bit[j]<rank:
                i=j
                rank-=self.bit[j]
            step//=2
        return i


def larger(a,b):
    if a is None: return b
    if b is None: return a
    return max(a,b)


class Scores:
    def __init__(self,n):
        self.size=1<<(n-1).bit_length()
        self.best=[None]*(2*self.size)
        self.lazy=[0]*(2*self.size)

    def _shift(self,i,amount):
        if self.best[i] is not None:
            score,source=self.best[i]
            self.best[i]=(score+amount,source)
            self.lazy[i]+=amount

    def _push(self,i):
        if self.lazy[i]:
            self._shift(2*i,self.lazy[i])
            self._shift(2*i+1,self.lazy[i])
            self.lazy[i]=0

    def set(self,pos,score):
        def walk(i,lo,hi):
            if hi-lo==1:
                self.best[i]=(score,pos)
                self.lazy[i]=0
                return
            self._push(i)
            mid=(lo+hi)//2
            if pos<mid: walk(2*i,lo,mid)
            else: walk(2*i+1,mid,hi)
            self.best[i]=larger(self.best[2*i],self.best[2*i+1])
        walk(1,0,self.size)

    def add(self,first,stop,delta):
        def walk(i,lo,hi):
            if stop<=lo or hi<=first or self.best[i] is None: return
            if first<=lo and hi<=stop:
                self._shift(i,delta)
                return
            self._push(i)
            mid=(lo+hi)//2
            walk(2*i,lo,mid)
            walk(2*i+1,mid,hi)
            self.best[i]=larger(self.best[2*i],self.best[2*i+1])
        walk(1,0,self.size)

    def maximum(self,first,stop):
        def walk(i,lo,hi):
            if stop<=lo or hi<=first or self.best[i] is None: return None
            if first<=lo and hi<=stop: return self.best[i]
            self._push(i)
            mid=(lo+hi)//2
            return larger(walk(2*i,lo,mid),walk(2*i+1,mid,hi))
        return walk(1,0,self.size)


@dataclass(frozen=True,slots=True)
class Read:
    source:int
    directory:int
    cost:int


def replay(times,raw,normalized,source_ready,directory_ready,*,max_source_age=None,max_directory_age=None):
    n=len(raw)
    require(len(times)==n+1 and all(x<=y for x,y in zip(times,times[1:])) and
            len(normalized)==len(source_ready)==len(directory_ready)==n and all(v>=0 for v in (*raw,*normalized)),
            "invalid proof completion calendar")
    require(all(x is None or x>=0 for x in (max_source_age,max_directory_age)),"invalid wall-clock limit")
    a=list(accumulate(raw,initial=0)); b=list(accumulate(normalized,initial=0))
    events=[]
    for kind,ready in enumerate((directory_ready,source_ready)):
        for i,at in enumerate(ready,1):
            if at is not None:
                require(at>=times[i],"proof completed before its input")
                events.append((at,kind,i))
    events.sort()
    scores=Scores(n+1);scores.set(0,0)
    order=Order(n+1);order.insert(0)
    result=[];j=0
    for t,now in enumerate(times[1:],1):
        while j<len(events) and events[j][0]<=now:
            _,source,i=events[j]
            if source:
                prev=order.select(order.before(i+1))
                scores.set(i,a[i]-b[i]+b[prev])
            else:
                rank=order.before(i)
                prev=order.select(rank)
                stop=order.select(rank+1) if rank<order.count else n+1
                scores.add(i,stop,b[i]-b[prev])
                order.insert(i)
            j+=1
        low=0 if max_source_age is None else bisect_left(times,now-max_source_age,hi=t+1)
        if max_directory_age is not None:
            threshold=bisect_left(times,now-max_directory_age,hi=t+1)
            rank=order.before(threshold)+1
            low=max(low,order.select(rank) if rank<=order.count else t+1)
        hit=scores.maximum(low,t+1) if low<=t else None
        if hit is None:
            result.append(None)
        else:
            value,s=hit
            d=order.select(order.before(s+1))
            result.append(Read(s,d,a[t]-value))
    return result
