"""Exact per-degree prefix archives for a public calendar, with batched evaluation of ragged time/frequency demands."""

from array import array
from bisect import bisect_right
from collections import defaultdict
from ctypes import CDLL,POINTER,c_int,c_size_t,c_uint64
from functools import lru_cache
from prefix_moment_archive import P,G,LIB
from packed_digit_runs import require


@lru_cache(None)
def selected_kernel():
    f=CDLL(str(LIB.resolve())).prefix_eval_selected
    f.argtypes=[POINTER(c_uint64),c_size_t,c_uint64,POINTER(c_uint64),c_size_t,POINTER(c_uint64)]
    f.restype=c_int
    return f


def selected(rows,start,frequencies):
    if not frequencies:return array('Q')
    if len(frequencies)==1 and not frequencies[0]:return array('Q',[sum(rows)%P])
    degrees=array('Q',frequencies);n=len(rows);m=len(degrees);out=array('Q',[0])*m
    require(selected_kernel()((c_uint64*n).from_buffer(rows),n,start,(c_uint64*m).from_buffer(degrees),
                m,(c_uint64*m).from_buffer(out))>=0,'invalid selected-frequency transform')
    return out


def ragged(rows,start,ends,degrees):
    """At each local end, return moments of rows[start:end) for its own set of frequencies."""
    require(len(ends)==len(degrees) and all(start<=t<=start+len(rows) for t in ends) and
            all(a<b for a,b in zip(ends,ends[1:])),'bad ordered evaluation boundaries')
    output=[array('Q',[0])*len(freq) for freq in degrees]
    def supply(begin,end,lo,hi):
        if begin==end or lo==hi:return
        keys=sorted({j for i in range(lo,hi) for j in degrees[i]})
        values=dict(zip(keys,selected(rows[begin-start:end-start],begin,keys),strict=True))
        for i in range(lo,hi):
            for k,j in enumerate(degrees[i]):output[i][k]=(output[i][k]+values[j])%P
    def visit(begin,lo,hi):
        if hi==lo:return
        if hi==lo+1:
            supply(begin,ends[lo],lo,hi);return
        mid=(lo+hi)//2;pivot=ends[mid-1]
        supply(begin,pivot,mid,hi)
        visit(begin,lo,mid);visit(pivot,mid,hi)
    visit(start,0,len(ends))
    return output


class OptimalArchive:
    def __init__(self,rows,calendar,budgets,*,slow=False):
        require(rows.typecode=='Q' and all(v<P for v in rows) and budgets and
                all(type(v) is int and v>=0 for v in budgets) and all(a<=b for a,b in zip(budgets,budgets[1:])) and
                all(0<t<=len(rows) for t in calendar) and all(a<b for a,b in zip(calendar,calendar[1:])),
                'invalid signed-calendar degree budgets')
        self.raw=rows;self.budgets=tuple(budgets)
        self.ends=[array('Q') for _ in budgets];self.values=[array('Q') for _ in budgets]
        self.regular=isinstance(calendar,range) and (calendar.start,calendar.step)==(1,1)
        events=defaultdict(list)
        for j,g in enumerate(budgets):
            es=self.ends[j]
            if self.regular:es.extend(range(g+1,calendar.stop,g+1))
            else:
                i=bisect_right(calendar,g)
                while i<len(calendar):
                    t=calendar[i];es.append(t);i=bisect_right(calendar,t+g,i+1)
            for t in es:events[t].append(j)
        dates=sorted(events)
        if slow:
            for j,es in enumerate(self.ends):
                pos=0;total=0
                for t in es:
                    total=(total+selected(rows[pos:t],pos,[j])[0])%P
                    self.values[j].append(total);pos=t
        else:
            result=ragged(rows,0,dates,[events[t] for t in dates])
            for t,vals in zip(dates,result,strict=True):
                for j,v in zip(events[t],vals,strict=True):self.values[j].append(v)
        if self.regular:self.ends=None

    def prefix(self,n,r):
        require(0<=n<=len(self.raw) and 0<=r<=len(self.budgets),'unsupported archived source prefix')
        known=array('Q',[0])*r;requests=defaultdict(list);reads=0
        for j in range(r):
            if self.regular:
                step=self.budgets[j]+1;k=n//step-1;a=(k+1)*step
            else:
                k=bisect_right(self.ends[j],n)-1;a=self.ends[j][k] if k>=0 else 0
            if k>=0:known[j]=self.values[j][k];reads+=1
            if a<n:requests[a].append(j)
        if not requests:return known,dict(raw_cells=0,stored_cells=reads,groups=0)
        dates=sorted(requests);earliest=dates[0]
        tail=self.raw[earliest:n]  # All subsequent subdivision reads use this one local copy.
        def apply(a,b,indices):
            if a==b or not indices:return
            freq=sorted(indices)
            for j,v in zip(freq,selected(tail[a-earliest:b-earliest],a,freq),strict=True):known[j]=(known[j]+v)%P
        def visit(lo,hi,end):
            if lo+1==hi:apply(dates[lo],end,requests[dates[lo]]);return
            mid=(lo+hi)//2;pivot=dates[mid]
            apply(pivot,end,[j for a in dates[lo:mid] for j in requests[a]])
            visit(lo,mid,pivot);visit(mid,hi,end)
        visit(0,len(dates),n)
        return known,dict(raw_cells=len(tail),stored_cells=reads,groups=len(dates))

    @property
    def field_words(self):return sum(map(len,self.values))


def minimum_slowdown(n,cap,words):
    """Smallest integral C permitting tails of at most C*(j+1) on every original prefix."""
    def occupied(c):return sum(n//(1+c*(j+1)) for j in range(cap))
    lo=-1;hi=n
    while hi>lo+1:
        m=(lo+hi)//2
        if occupied(m)<=words:hi=m
        else:lo=m
    return hi,occupied(hi)
