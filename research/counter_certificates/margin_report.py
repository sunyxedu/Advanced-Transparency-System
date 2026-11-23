"""Search an authenticated margin assignment without expanding all forced positive entries on installation."""

from bisect import bisect_left,bisect_right
from heapq import merge

from ferrers_profile import RMQ
from margin_components import check_labels
from packed_digit_runs import require


def strict_counts(scope,rows,cols):
    """Compute all numbers of strict forced positives, and ties, using only rank labels and support ranges."""
    bins={}
    for p,b in enumerate(cols):bins.setdefault(b,[]).append(p)
    bit=[0]*(len(cols)+1);ordered=sorted(bins.items());j=0
    def total(i):
        s=0
        while i:s+=bit[i];i-=i&-i
        return s
    result={}
    for k in sorted(rows,key=rows.__getitem__):
        alpha=rows[k];a,b,r=scope.unknown[k]
        while j<len(ordered) and ordered[j][0]<alpha:
            for p in ordered[j][1]:
                v=p+1
                while v<len(bit):bit[v]+=1;v+=v&-v
            j+=1
        equal=bins.get(alpha,());t=bisect_left(equal,b)-bisect_left(equal,a)
        strict=total(b)-total(a);z=r-strict
        require(0<=z<=t,'inconsistent strict source quota')
        result[k]=(strict,t,z)
    return result,bins


def exceptions(scope,rows,cols,actual):
    counts,bins=strict_counts(scope,rows,cols);out={}
    for k,(a,b,r) in scope.unknown.items():
        _,t,z=counts[k];alpha=rows[k]
        pos=tuple(p for p in actual[k] if cols[p]==alpha)
        if z<=t-z:out[k]=pos
        else:
            equal=bins[alpha];found=set(pos);i=bisect_left(equal,a);j=bisect_left(equal,b)
            out[k]=tuple(p for p in equal[i:j] if p not in found)
    return out


class Index:
    """Each correction must be licensed as present/absent by the original source or one checked table digest."""
    def __init__(self,scope,rows,cols,correction):
        check_labels(scope,rows,cols)
        self.scope=scope;self.rows=rows;self.cols=cols;self.rmq=RMQ(cols)
        counts,_=strict_counts(scope,rows,cols);self.sparse={};self.holes={}
        require(set(correction)==set(rows),'incomplete tied row data')
        for k,(a,b,r) in scope.unknown.items():
            _,t,z=counts[k];p=tuple(correction[k]);alpha=rows[k]
            require(len(p)==min(z,t-z) and all(type(i) is int and a<=i<b and cols[i]==alpha for i in p)
                    and all(x<y for x,y in zip(p,p[1:])),'bad tied quota, type or order')
            if z<=t-z:self.sparse[k]=p;continue
            left=[];right=[]
            for i in p:
                if right and (right[-1]+1==i or cols[self.rmq.at(right[-1]+1,i)]>alpha):
                    right[-1]=i
                else:left.append(i);right.append(i)
            self.holes[k]=(left,right)

    def _latest(self,a,b,threshold):
        position=self.rmq.last(a,b,threshold+1)
        return -1 if position is None else position

    def read(self,k,low,high,last=False):
        require(type(last) is bool and 0<=low<=high<=self.scope.n,'bad semantic window')
        if low==high:return ()
        fixed=[(max(a,low),min(b,high)) for a,b in self.scope.fixed.get(k,()) if max(a,low)<min(b,high)]
        limit=self.scope.unknown.get(k)
        if limit is None:
            if last:return (fixed[-1][1]-1,) if fixed else ()
            return tuple(p for a,b in fixed for p in range(a,b))
        u,v,_=limit;a,b=max(low,u),min(high,v)
        threshold=self.rows[k]-(k in self.sparse)
        if last:
            candidate=max((y-1 for x,y in fixed),default=-1)
            result=self._latest(a,b,threshold)
            if k in self.sparse:
                ps=self.sparse[k];j=bisect_left(ps,b)-1
                if j>=0 and a<=ps[j]:candidate=max(candidate,ps[j])
            elif result>=0:
                starts,ends=self.holes[k];i=bisect_right(starts,result)-1
                if i>=0 and result<=ends[i]:result=self._latest(a,starts[i],threshold)
            candidate=max(candidate,result)
            return (candidate,) if candidate>=0 else ()
        additions=()
        def positive():
            if a>=b:return
            if k in self.sparse:yield from self.rmq.report(a,b,threshold+1);return
            starts,ends=self.holes[k];i=bisect_left(ends,a);start=a
            while i<len(starts) and starts[i]<b:
                yield from self.rmq.report(start,min(b,starts[i]),threshold+1)
                start=ends[i]+1;i+=1
            yield from self.rmq.report(start,b,threshold+1)
        if k in self.sparse and a<b:
            ps=self.sparse[k];additions=ps[bisect_left(ps,a):bisect_left(ps,b)]
        return tuple(merge(positive(),additions,*(range(x,y) for x,y in fixed)))
