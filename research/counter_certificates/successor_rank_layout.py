"""Optimal single-endpoint rank tree when the supplied rolling seed can replace a predecessor sibling."""

from dataclasses import dataclass
from rank_page_cover import split_size
from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from monotone_graph import Reader


def budget(n):
    require(type(n) is int and n>=0,'invalid occurrence count')
    if n<=1:return 0
    h=1
    while (2 if h==1 else 3<<(h-2))<n:h+=1
    return h


@dataclass(frozen=True,slots=True)
class Shape:
    n:int
    base:int
    expanded:int

    @classmethod
    def make(cls,n,optimized):
        h=budget(n)
        base=1<<max(0,h-1) if optimized and n>2 else n
        return cls(n,base,max(0,n-base))

    def cut(self,first,n):
        if not self.expanded:return split_size(n)
        e=self.expanded
        def ordinal(rank):
            if rank>=3*e:return rank-e
            t,r=divmod(rank,3)
            return 2*t+int(r>0)
        b,f=ordinal(first),ordinal(first+n)
        if f-b==1:
            require(n==2,'malformed expanded leaf')
            return 1
        require((f-b)&(f-b-1)==0,'unbalanced source skeleton segment')
        mid=(b+f)//2
        return mid+min(e,mid//2)-first

    def path(self,j):
        require(type(j) is int and 0<=j<self.n,'point outside ordered source')
        first,n=0,self.n
        result=[]
        while n>1:
            m=self.cut(first,n)
            if j<first+m:result.append((first+m,n-m,True));n=m
            else:result.append((first,m,False));first+=m;n-=m
        return list(reversed(result))

    def fold(self,points,first,n):
        if n==1:return points[first]
        m=self.cut(first,n)
        return TreeHash.join(self.fold(points,first,m),self.fold(points,first+m,n-m))

    def materialize(self,points):
        nodes={}
        def visit(a,n):
            if n==1:z=points[a]
            else:
                m=self.cut(a,n);z=TreeHash.join(visit(a,m),visit(a+m,n-m))
            nodes[a,n]=z;return z
        root=visit(0,self.n) if self.n else TreeHash.empty
        return root,nodes


def shape_link(points,old,alt):
    """Direct maximal-equal-subtree evidence for two roots binding the same ordered point digests."""
    require(old.n==alt.n==len(points),'different source universes')
    x,old_nodes=old.materialize(points)
    y,new_nodes=alt.materialize(points)
    def emit(a,n):
        # Equal extent alone is insufficient if that subtree has different internal bracketing.
        if old_nodes[a,n]==new_nodes.get((a,n)):return [old_nodes[a,n]]
        m=old.cut(a,n);return emit(a,m)+emit(a+m,n-m)
    if not old.n or x==y:return x,y,b''
    return x,y,b''.join(emit(0,old.n))


def link_read(expected,old,alt,packet):
    require(old.n==alt.n and type(packet) is bytes,'incompatible point sets')
    n=old.n
    if not n:
        require(not packet and expected==TreeHash.empty,'invalid empty sorted source');return expected
    # Intern structural classes; positional extent and structure must match, even for a singleton or ragged subtree.
    interner={};shapes=[]
    def label(layout):
        indexed={}
        def issue(a,n):
            if n==1:v=0
            else:
                m=layout.cut(a,n);pair=issue(a,m),issue(a+m,n-m)
                v=interner.setdefault(pair,len(interner)+1)
            indexed[a,n]=v;return v
        issue(0,n);return indexed
    ls,rs=label(old),label(alt)
    if ls[0,n]==rs[0,n]:
        require(not packet,'unused same-tree bridge');return expected
    reader=Reader(packet);park={}
    def recover(layout,a,n,first):
        if ls.get((a,n))==rs.get((a,n)):
            if first:park[a,n]=reader.take(32)
            return park[a,n]
        m=layout.cut(a,n)
        return TreeHash.join(recover(layout,a,m,first),recover(layout,a+m,n-m,first))
    root=recover(old,0,n,True);require(root==expected,'wrong authenticated old rolling root')
    new=recover(alt,0,n,False);reader.done();return new


def multi(layout,positions,*,hidden,selected):
    from bisect import bisect_left
    ordered=sorted(positions)
    require(all(type(j) is int and 0<=j<layout.n for j in ordered),'invalid sorted point rank')
    def visit(a,n,lo,hi):
        if lo==hi:return hidden(a,n)
        if n==1:return selected(a)
        m=layout.cut(a,n);at=bisect_left(ordered,a+m,lo,hi)
        return TreeHash.join(visit(a,m,lo,at),visit(a+m,n-m,at,hi))
    return visit(0,layout.n,0,len(ordered)) if ordered else None
