"""Verify cross-key empty-window and count bounds, using authenticated row supports and raw-position fanout."""

from bisect import bisect_left
from collections import Counter
from itertools import accumulate
from packed_digit_runs import require


class Margins:
    """All coordinates are local to one unchanged original frame; input metadata is independently authenticated."""
    def __init__(self,fanout,rows,*,extrema=True):
        self.n=len(fanout);self.meta=dict(rows);self.extrema=extrema;self.fanout=tuple(fanout)
        require(all(type(c) is int and 0<=c<=len(rows) for c in fanout),'invalid source fanout')
        diff=[0]*(self.n+1);self.unknown={};self.fixed={}
        def force(lo,hi):
            diff[lo]+=1;diff[hi]-=1
        for k,(first,last,count) in rows.items():
            require(0<=first<=last<self.n and 1<=count<=last-first+1 and
                    (count==1)==(first==last),'invalid genuine group')
            if extrema:
                a,b=first,last+1
                if count==b-a:
                    self.fixed[k]=((a,b),);force(a,b)
                else:
                    self.fixed[k]=((a,a+1),(b-1,b));force(a,a+1);force(b-1,b)
                    if count>2:self.unknown[k]=(a+1,b-1,count-2)
            elif count==self.n:
                self.fixed[k]=((0,self.n),);force(0,self.n)
            else:self.unknown[k]=(0,self.n,count)
        self.cols=[c-x for c,x in zip(fanout,accumulate(diff),strict=False)]
        require(len(self.cols)==self.n and min(self.cols,default=0)>=0 and
                sum(self.cols)==sum(r for a,b,r in self.unknown.values()),'inconsistent residual fanout')

    def known_one(self,k,p):
        return any(a<=p<b for a,b in self.fixed.get(k,()))

    def check_zero(self,k,targets,J,licensed=()):
        """Licensed positive cells must already have been verified against this same source frame."""
        targets=set(targets);J=set(J);facts=set(licensed)
        require(all(type(p) is int and 0<=p<self.n for p in targets|J),'invalid original column')
        removed=Counter();outside=Counter();cols=Counter()
        for key,p in facts:
            a,b,r=self.unknown.get(key,(0,0,0))
            require(a<=p<b and r>0,'unrecognized residual membership fact')
            removed[key]+=1;outside[key]+=int(p not in J);cols[p]+=1
        require(all(c<=self.cols[p] for p,c in cols.items()),'too many disclosed column positives')
        require(all(not self.known_one(k,p) and (k,p) not in facts for p in targets),'a required absence is present')
        target=self.unknown.get(k)
        if not target:return
        a,b,r=target
        remaining={p for p in targets if a<=p<b}
        if not remaining or removed[k]==r:return
        require(remaining<=J,'omitted unresolved candidate position')
        rank=[0,*accumulate(int(p in J) for p in range(self.n))]
        capacity=sum(self.cols[p]-cols[p] for p in J)
        forced=0
        for key,(a,b,r) in self.unknown.items():
            residual=r-removed[key];other=b-a-(rank[b]-rank[a])-outside[key]
            require(residual>=0 and other>=0,'impossible disclosed incidence')
            low=max(0,residual-other);forced+=low
            if key==k:require(low==0,'query may still receive an in-window occurrence')
        require(capacity==forced,'positive cross-key capacity can still enter the window')


def lower_quotas(unknown,windows):
    """Offline evaluation of all interval lower quotas with two signed orthogonal dominance sweeps."""
    events=[]
    for a,b,r in unknown.values():
        require(a<b and 0<=r<=b-a,'invalid row quota')
        gap=b-a-r
        events.extend(((a,gap,1),(b-gap,gap,-1)))
    for a,b in windows:require(0<=a<=b,'invalid interval')
    answers=[0]*len(windows)
    def sweep(second):
        points=sorted((t,e+t if second else e,sign) for t,e,sign in events)
        values=sorted({v for _,v,_ in points});count=[0]*(len(values)+1);mass=count.copy()
        order=sorted(range(len(windows)),key=lambda i:windows[i][0],reverse=second)
        if second:points.reverse()
        j=0
        for i in order:
            a,b=windows[i];bound=b if second else b-a
            while j<len(points) and ((points[j][0]>a) if second else (points[j][0]<=a)):
                _,v,sign=points[j];j+=1
                pos=bisect_left(values,v)+1
                while pos<len(count):
                    count[pos]+=sign;mass[pos]+=v*sign;pos+=pos&-pos
            pos=bisect_left(values,bound)
            while pos:
                answers[i]+=bound*count[pos]-mass[pos];pos-=pos&-pos
    sweep(False);sweep(True)
    return answers
