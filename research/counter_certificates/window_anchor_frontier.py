"""Choose payload anchors over a fixed original key in linear time for the family of all historical windows."""

from bisect import bisect_left
from dataclasses import dataclass
from itertools import accumulate

from packed_digit_runs import require


def triangle(n):
    return n*(n+1)//2


class Windows:
    def __init__(self,n,points,*,latest=False,observed=None):
        self.n=n;self.p=points;self.latest=latest;self.hist=None
        if observed is None:
            self.total=triangle(n)
            self.gaps=[0,*accumulate(triangle(b-a-1) for a,b in zip(points,points[1:]))]
            ends=(*points[1:],n)
            self.last=[0,*accumulate((p+1)*(q-p) for p,q in zip(points,ends))]
        else:
            self.total=0
            hist=[[0]*(len(points)+2) for _ in range(4)]
            for lo,hi in observed:
                require(0<=lo<=hi<=n,'query outside original prefix')
                if lo==hi:continue
                self.total+=1
                l=bisect_left(points,lo);r=bisect_left(points,hi)
                if l<r:
                    if latest:l=r-1
                    hist[0][l+1]+=1;hist[1][r]+=1
                hist[2][l+1]+=1;hist[3][r]+=1
            self.hist=[list(accumulate(h)) for h in hist]

    def counts(self,a,b):
        if self.hist is not None:
            left,right,all_left,all_right=self.hist
            return left[b]-right[a],all_left[b]-all_right[a]
        gaps=self.gaps[b-1]-self.gaps[a]
        if self.latest:
            hits=self.last[b]-self.last[a]
            return hits,hits+gaps
        hull=self.total-triangle(self.p[a])-triangle(self.n-1-self.p[b-1])
        return hull-gaps,hull


@dataclass(slots=True)
class Piece:
    a:int
    b:int
    lo:int
    size:int
    depth:int
    hits:int
    hull:int
    words:int
    joins:int
    children:tuple


def raw_depth(n,lo,size):
    if size&(size-1):
        return lo.bit_count()
    h=(n^lo).bit_length()-1
    peak=1<<h
    return (n>>(h+1)).bit_count()+int(bool(n&(peak-1)))+h-(size.bit_length()-1)


def hierarchy(n,points,windows):
    require(n==windows.n and points==windows.p and points and 0<=points[0]<=points[-1]<n and
            all(i<j for i,j in zip(points,points[1:])),'invalid original anchor ranks')
    nodes=[];separators=[];roots=[]
    def add(a,b,lo,size,left=None,right=None):
        hit,hull=windows.counts(a,b);d=raw_depth(n,lo,size)
        words=joins=0;children=()
        if left is not None:
            x,y=nodes[left],nodes[right];children=left,right
            skipped=(x.depth-d-1)*x.hits+(y.depth-d-1)*y.hits
            words=x.words+y.words+skipped+2*hit-x.hits-y.hits
            joins=x.joins+y.joins+skipped+hit
        node=Piece(a,b,lo,size,d,hit,hull,words,joins,children)
        roots.append(len(nodes));nodes.append(node)
    def merge():
        level=separators.pop();r=roots.pop();l=roots.pop()
        width=1<<(level+1);lo=points[nodes[l].a]//width*width
        add(nodes[l].a,nodes[r].b,lo,min(width,n-lo),l,r)
    add(0,1,points[0],1)
    for i in range(1,len(points)):
        level=(points[i-1]^points[i]).bit_length()-1
        while separators and separators[-1]<level:merge()
        require(not separators or separators[-1]>level,'noncanonical split priority')
        separators.append(level)
        add(i,i+1,points[i],1)
    while separators:merge()
    return nodes


def choose(nodes,*,binding,word=1,join=0,empty_hull=0,touch=0):
    """Prices are nonnegative; multiply a one-time binding price by the horizon to optimize expectations."""
    require(min(binding,word,join,empty_hull,touch)>=0,'negative resource cost')
    prices=[];stops=[]
    for v in nodes:
        stop=binding+word*v.words+join*v.joins+empty_hull*(v.hull-v.hits)+touch*v.hits
        split=sum(prices[i] for i in v.children)
        keep=not v.children or stop<=split
        prices.append(stop if keep else split);stops.append(keep)
    selected=[];stack=[len(nodes)-1]
    while stack:
        i=stack.pop()
        if stops[i]:selected.append(nodes[i])
        else:stack.extend(reversed(nodes[i].children))
    return prices[-1],selected
