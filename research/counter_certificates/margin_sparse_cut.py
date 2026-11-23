"""Check a joint native omission certificate once from authenticated anonymous types and sparse fanout runs."""

from bisect import bisect_left
from collections import Counter
from itertools import accumulate
from margin_tie_opening import read
from packed_digit_runs import require


def nonzero_runs(values):
    runs=[]
    for i,q in enumerate(values):
        if not q:continue
        if runs and runs[-1][1:]==(i,q):runs[-1]=(runs[-1][0],i+1,q)
        else:runs.append((i,i+1,q))
    return runs


class Intervals:
    def __init__(self,n,runs):
        self.runs=tuple(map(tuple,runs));self.starts=[];self.end=[];previous=-1
        for a,b in self.runs:
            require(type(a) is int and type(b) is int and previous<a<b<=n and a>=0,'noncanonical cut intervals')
            self.starts.append(a);self.end.append(b);previous=b
        self.total=[0,*accumulate(b-a for a,b in self.runs)]

    def rank(self,p):
        i=bisect_left(self.starts,p)
        return self.total[i]-max(0,self.end[i-1]-p) if i else 0

    def count(self,a,b):return self.rank(b)-self.rank(a)


def grouped_type(f,l,c):
    return (f+1,l,c-2) if c>2 and c<l-f+1 else None


def verified_fields(f,l,c,offset=0):
    require(0<=f<=l and 0<c<=l-f+1 and (c==1)==(f==l),'incorrect native subrow')
    if c==l-f+1:return ((f-offset,l+1-offset),)
    return ((f-offset,f+1-offset),(l-offset,l+1-offset))


def check(n,fanout_runs,type_rows,named,roots,packets,targets,lo,hi,J,*,base=0):
    """named keys and roots, anonymous class multiplicities and baseline runs must be licensed by the same origin."""
    targets=set(targets)
    require(0<=lo<=hi<=n and set(packets)<=set(roots) and set(packets)<=set(named) and targets<=set(named),
            'undeclared original supplier or date')
    cut=Intervals(n,J)
    types=Counter()
    for a,b,q,mult in type_rows:
        require(0<=a<b<=n and 0<q<b-a and mult>0 and not types[a,b,q],'invalid anonymous native type')
        types[a,b,q]=mult
    capacity=0;mass=0;last=0
    for a,b,c in fanout_runs:
        require(last<=a<b<=n and c>0,'overlapping anonymous counts')
        capacity+=c*cut.count(a,b);mass+=c*(b-a);last=b
    require(sum(q*times for (_,_,q),times in types.items())==mass,'incompatible original summaries')
    split={};active=set()
    for key,data in packets.items():
        old=named[key];root=roots[key];require(old is not None,'absent supplier')
        require((root.first-base,root.last-base,root.count)==tuple(old),'different authenticated key geometry')
        t=grouped_type(*old)
        if t:
            require(types[t]>0,'wrong native type for disclosed group');types[t]-=1
        frontier=read(root,{},data)
        # Undo the original subtraction for this group only; the finer certified frontiers replace it.
        capacity+=sum(cut.count(a,b) for a,b in verified_fields(*old))
        new=[]
        for v in frontier:
            f,l,c=v.first-base,v.last-base,v.count
            capacity-=sum(cut.count(a,b) for a,b in verified_fields(f,l,c))
            tp=grouped_type(f,l,c)
            if tp:types[tp]+=1
            new.append((f,l,c))
        split[key]=new
    for key in targets:
        if named[key] is None:continue
        for f,l,c in split.get(key,(named[key],)):
            if hi<=f or l<lo or lo==hi:continue
            require(all(max(lo,a)>=min(b,hi) for a,b in verified_fields(f,l,c)),'known occurrence in alleged empty window')
            t=grouped_type(f,l,c)
            if t:
                a,b,r=t;left=max(a,lo);right=min(b,hi)
                if left<right:
                    require(cut.count(left,right)==right-left,'uncovered ambiguous position')
                    active.add(t)
    if active:
        lower=0
        for (a,b,r),mult in types.items():
            if not mult:continue
            floor=max(0,r-(b-a-cut.count(a,b)));lower+=mult*floor
            if (a,b,r) in active:require(floor==0,'query has no zero-count certificate')
        require(capacity==lower,'positive residual quota could supply the query')
    return True


def hint_intervals(n,lo,hi,hint):
    """Read small default, sparse and run hints without expanding a long implicit original span."""
    if not hint:return ((lo,hi),) if lo<hi else ()
    tag=hint[:1];data=hint[1:];w=max(1,(n.bit_length()+7)//8)
    if tag==b'B':
        require(len(data)==(n+7)//8 and (not n%8 or data[-1]<(1<<(n%8))),'bad cut bitmap')
        ids=(p for p in range(n) if data[p//8]>>(p%8)&1)
        intervals=((p,p+1) for p in ids)
    else:
        require(len(data)%w==0,'truncated cut label')
        ids=[int.from_bytes(data[i:i+w],'big') for i in range(0,len(data),w)]
        require(ids==sorted(set(ids)) and all(v<=n for v in ids),'bad original cut coordinates')
        if tag==b'R':
            require(len(ids)%2==0,'unclosed cut run');return tuple(zip(ids[::2],ids[1::2],strict=True))
        require(tag in (b'I',b'E') and all(v<n and not lo<=v<hi for v in ids),'bad explicit cut')
        if tag==b'E':
            intervals=[(a,b) for a,b in zip([0,*[p+1 for p in ids]],[*ids,n],strict=True) if a<b]
        else:
            intervals=[(p,p+1) for p in ids]
            if lo<hi:intervals.append((lo,hi))
            intervals.sort()
    out=[]
    for a,b in intervals:
        if out and out[-1][1]==a:out[-1]=out[-1][0],b
        else:out.append((a,b))
    return tuple(out)
