"""One RFC tree cut supplies chosen raw leaves, every original publication tile, and all application raw prefix digests."""

from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
from packed_digit_runs import require
from rfc_source_batch import aligned_widths,fold
from vindex_history import digest,uint


class Cells:
    def __init__(self,pins,provided,opaque):
        self.pins=pins;self.provided=provided;self.opaque=opaque
        self.points=sorted(provided);self.cursor=0;self.forks=0;self.frontier=0;self.nodes={}
    def join(self,a,b):
        self.forks+=1
        return TreeHash.join(a,b)
    def get(self,a,w):
        if self.cursor==len(self.points) or self.points[self.cursor]>=a+w:
            h=self.pins.get(w) if a==0 else None
            if h is None:h=self.opaque(a,w);self.frontier+=1
        elif w==1:
            p=self.points[self.cursor];require(a==p,'wrong raw leaf order');self.cursor+=1;h=self.provided[p]
        else:
            m=w//2;h=self.join(self.get(a,m),self.get(a+m,m))
        self.nodes[a,w]=h
        return h


def frame(tree,lo,end,pins,values):
    src=tree.at(end);wire=[]
    def emit(a,w):
        h=src.subroot(a,w);wire.append(h);return h
    c=Cells(pins,values,emit);at=lo
    for b in sorted({end,*(i for i in pins if lo<i<end)}):
        for w in aligned_widths(at,b):
            c.get(at,w);at+=w
    require(c.cursor==len(c.points),'raw disclosure is outside the original frame')
    return b''.join(wire)


class Cut:
    def __init__(self,size,limits,pins,provided,opaque):
        require(uint(size) and size>0 and all(uint(n) and n<=size for n in limits) and
                all(uint(n) and n<=size and digest(h) for n,h in pins.items()) and
                all(uint(p) and p<size and digest(h) for p,h in provided.items()),'invalid original raw coordinates')
        c=Cells(pins,provided,opaque)
        self.n=size;self.nodes=c.nodes;self.roots={0:TreeHash.empty};fold_forks=0
        peaks=[];start=0
        for end in sorted({size,*pins,*limits}-{0}):
            for width in aligned_widths(start,end):
                a,w=start,width;h=c.get(a,w)
                while peaks and peaks[-1][1]==w:
                    before,_,left=peaks.pop();require(before+w==a,'wrong shared original alignment')
                    h=c.join(left,h);a=before;w*=2;self.nodes[a,w]=h
                peaks.append((a,w,h));start+=width
            self.roots[end]=fold([v for _,_,v in peaks])
            fold_forks+=len(peaks)-1
        self.forks=c.forks+fold_forks;self.frontier=c.frontier
        require(c.cursor==len(c.points) and all(self.roots[n]==h for n,h in pins.items()),'different application raw prefix')
        self.root=self.roots[size]

    def subroot(self,a,w):
        require((a,w) in self.nodes,'missing licensed original tile')
        return self.nodes[a,w]


def make(tree,size,limits,pins,provided):
    src=tree.at(size);parts=[]
    def take(a,w):
        h=src.subroot(a,w);parts.append(h);return h
    cut=Cut(size,limits,pins,provided,take)
    require(cut.root==src.root,'different actual original source body')
    return b''.join(parts),cut


def read(size,limits,pins,provided,proof):
    r=Reader(proof)
    cut=Cut(size,limits,pins,provided,lambda a,w:r.take(32));r.done()
    return cut
