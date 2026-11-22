"""One RFC tree cut supplies chosen raw leaves, every original publication tile, and all application raw prefix digests."""

from bisect import bisect_left

from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
from packed_digit_runs import require
from rfc_source_batch import aligned_widths,fold
from vindex_history import digest,uint


class Cut:
    def __init__(self,size,limits,pins,provided,opaque):
        require(uint(size) and size>0 and all(uint(n) and n<=size for n in limits) and
                all(uint(n) and n<=size and digest(h) for n,h in pins.items()) and
                all(uint(p) and p<size and digest(h) for p,h in provided.items()),'invalid original raw coordinates')
        self.n=size;self.nodes={};self.roots={0:TreeHash.empty};self.forks=0;self.frontier=0
        points=sorted(provided);cursor=0
        def join(a,b):
            self.forks+=1
            return TreeHash.join(a,b)
        def cell(a,w):
            nonlocal cursor
            if cursor==len(points) or points[cursor]>=a+w:
                # A separately claimed perfect prefix can be used as a witness; it is checked up to the external raw origin.
                h=pins.get(w) if a==0 else None
                if h is None:h=opaque(a,w);self.frontier+=1
            elif w==1:
                p=points[cursor];require(a==p,'wrong raw leaf order');cursor+=1;h=provided[p]
            else:
                m=w//2;h=join(cell(a,m),cell(a+m,m))
            self.nodes[a,w]=h
            return h
        peaks=[];start=0
        for end in sorted({size,*pins,*limits}-{0}):
            for width in aligned_widths(start,end):
                a,w=start,width;h=cell(a,w)
                while peaks and peaks[-1][1]==w:
                    before,_,left=peaks.pop();require(before+w==a,'wrong shared original alignment')
                    h=join(left,h);a=before;w*=2;self.nodes[a,w]=h
                peaks.append((a,w,h));start+=width
            self.roots[end]=fold([v for _,_,v in peaks])
            self.forks+=len(peaks)-1
        require(cursor==len(points) and all(self.roots[n]==h for n,h in pins.items()),'different application raw prefix')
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
