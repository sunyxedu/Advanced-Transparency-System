"""Retain raw records for a suffix and only the authenticated perfect peaks of its earlier prefix."""

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import split_size
from rfc_source_batch import fold
from vindex_history import digest


class Records:
    def __init__(self,start,rows):
        self.start,self.rows=start,tuple(rows)
        self.stop=start+len(self.rows)

    def __getitem__(self, key):
        if type(key) is slice:
            require(key.step in (None,1) and self.start <= key.start <= key.stop <= self.stop,
                    "unavailable preceding raw slice")
            return self.rows[key.start-self.start:key.stop-self.start]
        require(type(key) is int and self.start <= key < self.stop,"unavailable preceding raw position")
        return self.rows[key-self.start]


class Cut:
    def __init__(self,archive,n):
        self.archive,self.n=archive,n
        self.root=fold(tuple(h for _,_,h in archive.peaks_at(n)))

    def subroot(self,start,size):
        if size.bit_count()==1:
            require((start,size) in self.archive.nodes,"unavailable internal subtree of anchored old peak")
            return self.archive.nodes[start,size]
        require(start+size==self.n and size>1,"invalid nonperfect original range")
        half=split_size(size)
        return TreeHash.join(self.subroot(start,half),self.subroot(start+half,size-half))


class Archive:
    def __init__(self,start,peaks,rows):
        require(type(start) is int and 0<=start<1<<64 and len(peaks)==start.bit_count() and all(map(digest,peaks))
                and start+len(rows)<1<<64,"invalid original frontier")
        self.start,self.count,self.nodes=start,start,{}
        stack=[]
        i=0
        sizes=(1<<b for b in reversed(range(start.bit_length())) if start & (1<<b))
        for size,h in zip(sizes,peaks,strict=True):
            stack.append((i,size,h))
            self.nodes[i,size]=h
            i+=size
        for raw in rows:
            h=TreeHash.leaf(raw)
            left,width=self.count,1
            self.nodes[left,width]=h
            while stack and stack[-1][1]==width:
                left,_,prior=stack.pop()
                h,width=TreeHash.join(prior,h),2*width
                self.nodes[left,width]=h
            stack.append((left,width,h))
            self.count+=1

    def peaks_at(self,n):
        require(type(n) is int and self.start<=n<=self.count,"outside anchored raw interval")
        start=0
        for bit in reversed(range(n.bit_length())):
            width=1<<bit
            if n & width:
                yield start,width,self.nodes[start,width]
                start+=width

    def at(self,n):
        return Cut(self,n)
