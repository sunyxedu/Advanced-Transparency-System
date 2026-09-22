"""Close ordered proof cuts using adjacent-boundary LCA intervals.

Cut sizes remain authenticated. Closing functions are derived directly from
public endpoints without constructing either partial historical tree.
"""
from bisect import bisect_left
from dataclasses import asdict,dataclass
import importlib.util
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('boundary_lca_frozen_shapes',HERE.parent/'syntactic_prefix/model.py')
base=importlib.util.module_from_spec(spec); sys.modules[spec.name]=base; spec.loader.exec_module(base)
Profile,prior=base.Profile,base.prior
crypto=base.imported('boundary_lca_frozen_crypto',HERE.parent/'prefix_sizes/model.py')


@dataclass(frozen=True)
class Ancestor:
    start: int
    end: int
    arity: int

    @property
    def size(self):
        return self.end-self.start


def locate_binary(layout,index):
    recency=layout.n-index
    k=(recency+1).bit_length()-1
    j=k-1 if layout.tail(k)>=recency else k
    return j,layout.n-layout.tail(j+1),layout.n-layout.tail(j)


def range_bounds(layout,j):
    below=layout.cuts & ((1<<j)-1)
    above=layout.cuts & ~((1<<j)-1)
    lo=below.bit_length()
    hi=(above & -above).bit_length()-1 if above else layout.t-1
    return hi,lo


def binary_lca(n,boundary,limit,work):
    assert 0<boundary<n
    if n<=limit:
        return Ancestor(0,boundary+1,2)
    layout=base.lazy.Layout(n,work)
    j,start,end=locate_binary(layout,boundary)
    if start<boundary:
        k=boundary-start
        width=2*(k & -k)
        at=start+(k-1)//width*width
        return Ancestor(at,at+width,2)
    hi,lo=range_bounds(layout,j)
    if (layout.cuts>>j)&1:
        return Ancestor(0,n-layout.tail(lo),2)
    return Ancestor(n-layout.tail(hi+1),end,2)


class Decoder:
    def __init__(self,n,profile,kind):
        assert n>0 and kind in prior.KINDS
        self.n,self.profile,self.kind=n,profile,kind
        self.work=base.Work()
        self.layout=base.SourceLayout(n,profile,self.work)
        self.boundaries={0:self.layout.t,self.layout.ranges:0}
        self.calls=self.meta_calls=self.reductions=0

    def range_boundary(self,a):
        if a not in self.boundaries:
            self.boundaries[a]=self.layout.range_boundary(a)
        return self.n-self.layout.tail(self.boundaries[a])

    def locate(self,index):
        layout=self.layout
        recency=self.n-index
        low_total=layout.low_tail[-1]
        if recency<=low_total:
            j=bisect_left(layout.low_tail,recency)-1
        else:
            scaled=(recency-low_total+layout.scale-1)//layout.scale
            j,_,_=locate_binary(layout.core,layout.core.n-scaled)
            j+=len(layout.low)
        return j,self.n-layout.tail(j+1),self.n-layout.tail(j)

    def lca(self,boundary):
        assert 0<boundary<self.n
        self.calls+=1
        p,layout=self.profile,self.layout
        j,start,end=self.locate(boundary)
        if start<boundary:
            k=boundary-start
            h=1
            while h<=p.low_levels and k%p.width(h)==0:
                h+=1
            if h>p.low_levels:
                scaled=k//p.width(p.low_levels)
                h=p.low_levels+(scaled & -scaled).bit_length()
            width=p.width(h)
            at=start+(k-1)//width*width
            return Ancestor(at,at+width,p.arity(h))
        hi,lo=range_bounds(layout,j)
        across=bool((layout.cuts>>j)&1)
        if self.kind=='flat':
            return Ancestor(0,self.n-layout.tail(lo),2) if across else Ancestor(self.n-layout.tail(hi+1),end,2)
        limit=8 if self.kind=='nested8' else 0
        self.meta_calls+=1
        if not across:
            node=binary_lca(hi-lo+1,hi-j,limit,self.work)
            return Ancestor(self.n-layout.tail(hi+1-node.start),self.n-layout.tail(hi+1-node.end),node.arity)
        length=layout.ranges
        at=length-(layout.cuts & ((1<<(j+1))-1)).bit_count()
        if self.kind=='buffered':
            if at==length-1:
                return Ancestor(0,self.n,2)
            length-=1
        node=binary_lca(length,at,limit,self.work)
        return Ancestor(self.range_boundary(node.start),self.range_boundary(node.end),node.arity)

    def close(self,intervals,values,combine):
        assert intervals and len(intervals)==len(values)
        at=0
        for start,end in intervals:
            assert start==at<end
            at=end
        assert at==self.n
        stack=[(intervals[0][0],intervals[0][1],values[0])]
        operators=[]

        def reduce():
            ancestor,separators=operators.pop()
            arity=separators+1
            assert arity==ancestor.arity and arity in (2,self.profile.low_radix)
            children=stack[-arity:]
            assert len(children)==arity and (children[0][0],children[-1][1])==(ancestor.start,ancestor.end)
            joined=combine(tuple(x[2] for x in children))
            stack[-arity:]=[(ancestor.start,ancestor.end,joined)]
            self.reductions+=1

        for (start,end),value in zip(intervals[1:],values[1:]):
            ancestor=self.lca(start)
            while operators and operators[-1][0].size<ancestor.size:
                reduce()
            if operators and operators[-1][0].size==ancestor.size:
                assert operators[-1][0]==ancestor
                operators[-1][1]+=1
            else:
                operators.append([ancestor,1])
            stack.append((start,end,value))
        while operators:
            reduce()
        assert len(stack)==1 and stack[0][:2]==(0,self.n)
        return stack[0][2]

    def stats(self):
        return asdict(self.work)|{'lca_calls':self.calls,'meta_lca_calls':self.meta_calls,'reductions':self.reductions}


@dataclass(frozen=True)
class Proof:
    cut: tuple=()

    def logical_fixed_bytes(self):
        # One count plus sized hashes; no canonical-size compression is claimed.
        return 8+56*len(self.cut)


class Prover(crypto.Prover):
    def consistency(self,m,n):
        assert 0<=m<=n<=len(self.records)
        if m==0 or m==n:
            return Proof()
        a,b,cut=[self.root(m)],[self.root(n)],[]
        while a:
            x,y=a[-1],b[-1]
            sx,sy=self.summary(x),self.summary(y)
            if sx==sy:
                cut.append(sx); a.pop(); b.pop()
            else:
                target=a if x.size>=y.size else b
                target.extend(reversed(target.pop().children()))
        cut.extend(self.summary(x) for x in reversed(b))
        return Proof(tuple(cut))


class Verifier(crypto.Verifier):
    def consistency(self,old,new,proof):
        self.checkpoint(old); self.checkpoint(new)
        assert old.size<=new.size
        if old.size==0 or old.size==new.size:
            assert not proof.cut and (old.size==0 or old==new)
            return ()
        at,prefix,intervals=0,None,[]
        for i,node in enumerate(proof.cut):
            assert 0<node.size<=new.size and len(node.digest)==48
            end=at+node.size
            assert end<=new.size
            intervals.append((at,end)); at=end
            if at==old.size:
                prefix=i+1
        assert at==new.size and prefix is not None
        p=Profile(self.radix,self.levels)
        first,last=Decoder(old.size,p,self.kind),Decoder(new.size,p,self.kind)
        assert self.wrap(first.close(intervals[:prefix],proof.cut[:prefix],crypto.join))==old
        assert self.wrap(last.close(intervals,proof.cut,crypto.join))==new
        return first.stats(),last.stats()
