"""Exact prospective placement of shared native source releases, charging direct lookups and resumable states separately."""

from bisect import bisect_left,bisect_right
from dataclasses import dataclass
from math import isqrt

from packed_digit_runs import require


@dataclass(frozen=True)
class Stage:
    cumulative:int
    readers:tuple             # (saving of this reader's already licensed alternative, multiplicity)
    direct:int|None=None      # what an individual pays to consume this stage's source without resuming
    resume:int|None=None      # entire admissible bootstrap cost at this stage for later raw increments
    publish:int=0             # one charge for publishing/selecting the facility, common to its clients


@dataclass(frozen=True)
class Plan:
    cost:int
    selected:tuple
    restart_records:tuple
    raw_base:int


class Demand:
    def __init__(self,pairs):
        weights={}
        for h,w in pairs:weights[h]=weights.get(h,0)+w
        self.h=sorted(weights);self.w=[0];self.v=[0]
        for h in self.h:
            self.w.append(self.w[-1]+weights[h]);self.v.append(self.v[-1]+weights[h]*h)

    def benefit(self,b):
        i=bisect_right(self.h,b)
        return b*self.w[i]+self.v[-1]-self.v[i]


def _check(stages):
    previous=0
    for s in stages:
        require(type(s.cumulative) is int and s.cumulative>=previous and type(s.publish) is int and s.publish>=0,
                'source increments and common publication fees must be nonnegative')
        for v in (s.direct,s.resume):require(v is None or type(v) is int and v>=0,'invalid native source tariff')
        for h,w in s.readers:
            require(type(h) is int and 0<=h<=s.cumulative and type(w) is int and w>0,'invalid independently available client alternative')
        previous=s.cumulative


def _prices(s):
    b=None if s.resume is None else s.cumulative-s.resume
    d=None if s.direct is None else s.cumulative-s.direct
    return b,max(x for x in (b,d) if x is not None) if b is not None or d is not None else None


def evaluate(stages,selected):
    _check(stages);chosen=set(selected);require(len(chosen)==len(selected) and all(0<=i<len(stages) for i in chosen),'invalid release schedule')
    b=cost=base=0;records=[]
    for j,s in enumerate(stages):
        offered,local=_prices(s);available=b
        if j in chosen:
            require(local is not None,'unavailable source selected');cost+=s.publish
            available=max(available,local)
            if offered is not None and offered>b:b=offered;records.append(j)
        base+=sum(w*s.cumulative for _,w in s.readers)
        cost+=sum(w*(s.cumulative-max(h,available)) for h,w in s.readers)
    return Plan(cost,tuple(sorted(chosen)),tuple(records),base)


class Envelope:
    """Finite benefit coordinates; block-lazy affine additions with exact lower hulls for prefix minima."""
    def __init__(self,x):
        self.x=x;self.size=isqrt(len(x))+1;self.bound=[(l,min(l+self.size,len(x))) for l in range(0,len(x),self.size)]
        self.y=[None]*len(x);self.label=[0]*len(x);self.affine=[[0,0] for _ in self.bound]
        self.hulls=[[] for _ in self.bound];self.y[0]=0;self.rebuild(0)

    def materialize(self,j):
        a,b=self.affine[j]
        if a or b:
            l,r=self.bound[j]
            for i in range(l,r):
                if self.y[i] is not None:self.y[i]+=a*self.x[i]+b
            self.affine[j]=[0,0]

    def rebuild(self,j):
        l,r=self.bound[j];h=[]
        for i in range(l,r):
            if self.y[i] is None:continue
            while len(h)>=2:
                a,b=h[-2:]
                if (self.x[b]-self.x[a])*(self.y[i]-self.y[b])>(self.y[b]-self.y[a])*(self.x[i]-self.x[b]):break
                h.pop()
            h.append(i)
        self.hulls[j]=h

    def point(self,i):
        if self.y[i] is None:return None
        a,b=self.affine[i//self.size];return self.y[i]+a*self.x[i]+b,i

    def minimum(self,stop):
        result=None
        for j,(l,r) in enumerate(self.bound):
            if l>=stop:break
            if r<=stop:
                h=self.hulls[j]
                if not h:continue
                lo,hi=0,len(h)-1
                while lo<hi:
                    m=(lo+hi)//2
                    if self.point(h[m])<=self.point(h[m+1]):hi=m
                    else:lo=m+1
                v=self.point(h[lo])
            else:
                values=[x for i in range(l,stop) if (x:=self.point(i)) is not None];v=min(values,default=None)
            if v is not None and (result is None or v<result):result=v
        return result

    def add(self,l,r,a,b):
        if l>=r or (not a and not b):return
        for j in range(l//self.size,(r-1)//self.size+1):
            x,y=self.bound[j]
            if l<=x and y<=r:self.affine[j][0]+=a;self.affine[j][1]+=b;continue
            self.materialize(j)
            for i in range(max(x,l),min(y,r)):
                if self.y[i] is not None:self.y[i]+=a*self.x[i]+b
            self.rebuild(j)

    def improve(self,i,value,label):
        present=self.point(i)
        if present is not None and present[0]<=value:return False
        j=i//self.size;self.materialize(j);self.y[i]=value;self.label[i]=label;self.rebuild(j);return True


def schedule(stages):
    """General exact finite solver. An already-held option may differ between readers at the same date."""
    stages=tuple(stages);_check(stages);offers=[_prices(s) for s in stages]
    x=sorted({0}|{b for b,_ in offers if b is not None and b>0});states=Envelope(x);links=[None];demands=[]
    for i,(s,(b,d)) in enumerate(zip(stages,offers,strict=True)):
        demand=Demand(s.readers);demands.append(demand)
        lo=bisect_left(x,b) if b is not None else 0;previous=states.minimum(lo) if b is not None and b>0 else None
        savings=demand.benefit(d)-s.publish if d is not None else None;cut=lo
        if savings is not None:
            l,r=lo,len(x)
            while l<r:
                mid=(l+r)//2
                if demand.benefit(x[mid])<savings:l=mid+1
                else:r=mid
            cut=l
        # Record-free states can buy a point-only release at this date without changing the restart record.
        states.add(lo,cut,0,-savings if savings is not None else 0)
        starts=[0,*[bisect_left(x,h) for h in demand.h],len(x)]
        for j,(l,r) in enumerate(zip(starts,starts[1:])):
            a=-demand.w[j];v=demand.v[j]-demand.v[-1]
            states.add(l,min(r,lo),a,v);states.add(max(l,cut),r,a,v)
        if previous is not None:
            prior_value,prior_id=previous;tag=len(links);old_label=states.label[prior_id]
            if states.improve(lo,prior_value-savings,tag):links.append((i,old_label))
    value,j=states.minimum(len(x));label=states.label[j];records=set()
    while label:
        p,label=links[label];records.add(p)
    picked=[];best=0
    for i,(s,(b,d),demand) in enumerate(zip(stages,offers,demands,strict=True)):
        if i in records:
            picked.append(i);best=b
        elif d is not None and (b is None or b<=best) and demand.benefit(max(best,d))-demand.benefit(best)>s.publish:picked.append(i)
    result=evaluate(stages,picked)
    require(result.cost==result.raw_base+value,'optimal source traceback disagrees with actual tariff')
    return result


class Lines:
    """Li Chao envelope over the finite set of observed remaining service weights."""
    def __init__(self,x):self.x=x;self.data={}
    @staticmethod
    def value(line,x):return line[0]*x+line[1],-line[2]

    def add(self,line):
        node=1;l=0;r=len(self.x)-1
        while True:
            if node not in self.data:self.data[node]=line;return
            old=self.data[node];m=(l+r)//2
            left=self.value(line,self.x[l])>self.value(old,self.x[l]);middle=self.value(line,self.x[m])>self.value(old,self.x[m])
            if middle:self.data[node],line=line,old
            if l==r:return
            if left!=middle:r=m;node*=2
            else:l=m+1;node=2*node+1

    def best(self,i):
        l=0;r=len(self.x)-1;node=1;result=None
        while node in self.data:
            v=self.value(self.data[node],self.x[i]);result=v if result is None or v>result else result
            if l==r:break
            m=(l+r)//2
            if i<=m:r=m;node*=2
            else:l=m+1;node=2*node+1
        return result


def simple_schedule(stages):
    """O(m log²m) for equal direct/restart tariffs with a common raw-genesis alternative."""
    stages=tuple(stages);_check(stages)
    require(all(s.resume==s.direct and all(h==0 for h,w in s.readers) for s in stages),'simple source tariffs required')
    weight=sum(w for s in stages for _,w in s.readers);remaining=[]
    for s in stages:
        remaining.append(weight);weight-=sum(w for _,w in s.readers)
    x=sorted(set(remaining));bvals=sorted({s.cumulative-s.direct for s in stages if s.direct is not None and s.cumulative>s.direct})
    tree=[None]*(len(bvals)+1);best=(0,0);parents=[0]*(len(stages)+1)
    for j,s in enumerate(stages,1):
        if s.direct is None:continue
        b=s.cumulative-s.direct
        if b<=0:continue
        i=bisect_left(bvals,b);t=bisect_left(x,remaining[j-1]);result=(0,0);k=i
        while k:
            if tree[k] is not None:result=max(result,tree[k].best(t))
            k-=k&-k
        score=result[0]+b*remaining[j-1]-s.publish;parents[j]=-result[1];best=max(best,(score,-j))
        k=i+1
        while k<len(tree):
            if tree[k] is None:tree[k]=Lines(x)
            tree[k].add((-b,score,j));k+=k&-k
    ids=[];t=-best[1]
    while t:ids.append(t-1);t=parents[t]
    p=evaluate(stages,tuple(reversed(ids)))
    require(p.raw_base-p.cost==best[0],'incorrect shared release benefit');return p
