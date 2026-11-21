"""Authenticated leaf-oriented AVL concatenation for immutable chronological posting pages."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from nested_postings import Ref
from packed_digit_runs import require


@dataclass(frozen=True,slots=True)
class Summary:
    height:int
    pages:int
    ref:Ref

    def encode(self):
        require(type(self.pages) is int and 0<self.pages<=self.ref.count and type(self.height) is int
                and 1<=self.height<=2*self.pages.bit_length() and (self.pages==1)==(self.height==1),
                "invalid authenticated page tree extent")
        return pack(">IQ",self.height,self.pages)+self.ref.encode()


def branch(left,right):
    require(left.ref.last<right.ref.first and abs(left.height-right.height)<=1,"unordered or unbalanced page fork")
    body=b"PBFORK01"+left.encode()+right.encode()
    h=Ref(left.ref.first,right.ref.last,left.ref.count+right.ref.count,sha256(body).digest())
    return Summary(max(left.height,right.height)+1,left.pages+right.pages,h)


@dataclass(frozen=True,slots=True)
class Tree:
    summary:Summary
    children:tuple|None=None
    positions:tuple|None=None


def node(a,b):
    return Tree(branch(a.summary,b.summary),(a,b))


class Joins:
    """A verifier can start from just two old root summaries."""
    def __init__(self,openings=None):
        self.writing=openings is None
        self.data=[] if self.writing else iter(openings)

    def children(self,t):
        if self.writing:
            require(t.children is not None,"missing archived AVL children")
            a,b=t.children
            self.data.append((a.summary,b.summary))
        else:
            pair=next(self.data,None)
            require(type(pair) is tuple and len(pair)==2 and all(type(x) is Summary for x in pair),"missing page-tree fork")
            a,b=(Tree(x) for x in pair)
        require(branch(a.summary,b.summary)==t.summary,"unbound page-tree children")
        return a,b

    def balance(self,a,b):
        delta=a.summary.height-b.summary.height
        require(abs(delta)<=2,"invalid AVL rotation height")
        if delta==2:
            l,r=self.children(a)
            if l.summary.height>=r.summary.height:
                return node(l,node(r,b))
            x,y=self.children(r)
            return node(node(l,x),node(y,b))
        if delta==-2:
            l,r=self.children(b)
            if r.summary.height>=l.summary.height:
                return node(node(a,l),r)
            x,y=self.children(l)
            return node(node(a,x),node(y,r))
        return node(a,b)

    def concat(self,a,b):
        if a is None: return b
        if b is None: return a
        if a.summary.height>b.summary.height+1:
            l,r=self.children(a)
            return self.balance(l,self.concat(r,b))
        if b.summary.height>a.summary.height+1:
            l,r=self.children(b)
            return self.balance(self.concat(a,l),r)
        return node(a,b)

    def finish(self):
        if self.writing:
            return tuple(self.data)
        sentinel=object()
        require(next(self.data,sentinel) is sentinel,"unused AVL opening")


def balanced(pages):
    def build(lo,hi):
        if hi-lo==1: return pages[lo]
        m=(lo+hi)//2
        return node(build(lo,m),build(m,hi))
    return build(0,len(pages)) if pages else None
