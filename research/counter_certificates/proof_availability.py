"""Least additive cold cost over ordered, already completed proof endpoints, including receipt prices."""

from dataclasses import dataclass
from itertools import accumulate

from packed_digit_runs import require


@dataclass(frozen=True,slots=True)
class Read:
    source:int
    directory:int
    cost:int


def best(a,b):
    if a is None: return b
    if b is None: return a
    return max(a,b)


@dataclass(frozen=True,slots=True)
class Range:
    directory:tuple|None=None
    source:tuple|None=None
    pair:tuple|None=None


EMPTY=Range()


def merge(left,right):
    pair=best(left.pair,right.pair)
    if left.directory is not None and right.source is not None:
        a,d=left.directory
        b,s=right.source
        pair=best(pair,(a+b,s,d))
    return Range(best(left.directory,right.directory),best(left.source,right.source),pair)


def shift(r,a,b):
    def offset(entry,value):
        return (entry[0]+value,*entry[1:]) if entry is not None else None
    return Range(offset(r.directory,b),offset(r.source,a-b),offset(r.pair,a))


class Calendar:
    """Store the ordinary and receipt-price-only totals, so arbitrary historical ranges can be clipped."""
    def __init__(self,raw,normalized):
        require(len(raw)==len(normalized) and all(v>=0 for v in (*raw,*normalized)),"invalid tail costs")
        self.a=list(accumulate(raw,initial=0)); self.b=list(accumulate(normalized,initial=0))
        self.size=1<<(len(self.a)-1).bit_length()
        self.ordinary=[EMPTY]*(2*self.size)
        self.prices=[EMPTY]*(2*self.size)
        self.fees=[[None,None,None] for _ in self.a]

    def change(self,i,kind,price):
        require(0<=i<len(self.a) and kind in (0,1,2) and (price is None or price>=0),"invalid proof offer")
        self.fees[i][kind]=price
        d,s,joint=self.fees[i]
        pair=(-joint,i,i) if joint is not None else None
        if d is not None and s is not None:
            pair=best(pair,(-d-s,i,i))
        r=Range((-d,i) if d is not None else None,(-s,i) if s is not None else None,pair)
        pos=self.size+i
        self.prices[pos]=r
        self.ordinary[pos]=shift(r,self.a[i],self.b[i])
        while pos>1:
            pos//=2
            self.prices[pos]=merge(self.prices[2*pos],self.prices[2*pos+1])
            self.ordinary[pos]=merge(self.ordinary[2*pos],self.ordinary[2*pos+1])

    def _range(self,tree,first,stop):
        left=right=EMPTY
        first+=self.size
        stop+=self.size
        while first<stop:
            if first&1:
                left=merge(left,tree[first]);first+=1
            if stop&1:
                stop-=1;right=merge(tree[stop],right)
            first//=2;stop//=2
        return merge(left,right)

    def choose(self,observed,low,high):
        """The requested epoch interval is (low, high]; available later prefixes may authenticate it."""
        require(0<=low<=high<=observed<len(self.a),"invalid historical selection")
        left=shift(self._range(self.prices,0,low+1),self.a[low],self.b[low])
        middle=self._range(self.ordinary,low+1,high+1)
        right=shift(self._range(self.prices,high+1,observed+1),self.a[high],self.b[high])
        result=merge(merge(left,middle),right).pair
        if result is None: return None
        value,s,d=result
        return Read(s,d,self.a[high]-value)


def replay(times,raw,normalized,source_ready,directory_ready,*,max_source_age=None,max_directory_age=None,
           source_fee=None,directory_fee=None,joint_ready=None,joint_fee=None,windows=None):
    n=len(raw)
    require(len(times)==n+1 and all(x<=y for x,y in zip(times,times[1:])) and
            len(source_ready)==len(directory_ready)==n,"invalid proof completion calendar")
    require(all(x is None or x>=0 for x in (max_source_age,max_directory_age)),"invalid wall-clock limit")
    require(windows is None or len(windows)==n,"wrong number of historical windows")
    require((joint_ready is None)==(joint_fee is None),"joint availability and price must be paired")
    cal=Calendar(raw,normalized)
    events=[]
    def offers(kind,ready,fees,age,genesis):
        prices=[0]*n if fees is None else fees
        require(len(ready)==len(prices)==n and all(x>=0 for x in prices),"invalid prices")
        all_offers=[(0,times[0],0)] if genesis else []
        all_offers.extend((i,at,prices[i-1]) for i,at in enumerate(ready,1) if at is not None)
        for i,at,fee in all_offers:
            require(at>=times[i],"proof completed before its input")
            if age is not None and at>times[i]+age: continue
            events.append((at,0,i,kind,fee))
            if age is not None:
                # Expiration at a timestamp follows queries at that exact timestamp.
                events.append((times[i]+age,1,i,kind,None))
    offers(0,directory_ready,directory_fee,max_directory_age,True)
    offers(1,source_ready,source_fee,max_source_age,True)
    if joint_ready is not None:
        limits=[x for x in (max_source_age,max_directory_age) if x is not None]
        offers(2,joint_ready,joint_fee,min(limits) if limits else None,False)
    events.sort(key=lambda e:e[:4])
    result=[];j=0
    for t,now in enumerate(times[1:],1):
        while j<len(events) and events[j][:2]<=(now,0):
            _,_,i,kind,fee=events[j]
            cal.change(i,kind,fee)
            j+=1
        lo,hi=(0,t) if windows is None else windows[t-1]
        result.append(cal.choose(t,lo,hi))
    return result
