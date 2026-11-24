"""Compute masked native side values by public sparse erasure peeling, with dense-code fallback."""

from collections import deque

import numpy as np

from packed_digit_runs import require


class Sketch:
    def __init__(self,neighbors,bins):
        require(type(bins) is int and bins>0 and len(neighbors)>0,'invalid sparse check geometry')
        self.bins=bins
        self.n=len(neighbors)
        table=np.asarray(neighbors,dtype=np.int64)
        require(table.shape==(self.n,4) and np.all(table>=0) and np.all(table<bins),'bad public sparse neighbors')
        self.neighbors=tuple(tuple(int(x)+b*bins for b,x in enumerate(row)) for row in table)
        self.rows=4*bins

    @classmethod
    def sample(cls,size,cap,rng,*,ratio=4):
        require(0<cap<=size and ratio>0,'incorrect sparse erasure allowance')
        bins=max(1,int(np.ceil(cap*ratio)))
        return cls(rng.integers(0,bins,size=(size,4)),bins)

    def sums(self,indices,words):
        out=[0]*self.rows
        for i,w in zip(indices,words,strict=True):
            require(0<=i<self.n and type(w) is bytes and len(w)==32,'bad sparse native value')
            v=int.from_bytes(w,'little')
            for j in self.neighbors[i]:
                out[j]^=v
        return tuple(v.to_bytes(32,'little') for v in out)

    def schedule(self,erased,wanted):
        """Only undisclosed coordinates select the decoder, so the wire needs no branch marker."""
        degree=[0]*self.rows
        mixed=[0]*self.rows
        outstanding=set(wanted)
        require(len(outstanding)==len(wanted) and outstanding.issubset(erased) and len(set(erased))==len(erased),
                'invalid sparse side request')
        for i in erased:
            require(0<=i<self.n,'bad missing slot')
            for j in self.neighbors[i]:
                degree[j]+=1
                mixed[j]^=i
        queue=deque(j for j,q in enumerate(degree) if q==1)
        steps=[]
        while queue and outstanding:
            j=queue.popleft()
            if degree[j]!=1:
                continue
            i=mixed[j]
            steps.append((i,j))
            outstanding.discard(i)
            for k in self.neighbors[i]:
                degree[k]-=1
                mixed[k]^=i
                if degree[k]==1:
                    queue.append(k)
        return None if outstanding else steps

    def masked(self,schedule,wanted,sums):
        require(len(sums)==self.rows,'wrong number of sparse checks')
        cells=[int.from_bytes(w,'little') for w in sums]
        found={}
        for i,q in schedule:
            v=cells[q]
            found[i]=v
            for j in self.neighbors[i]:
                cells[j]^=v
        return [found[i].to_bytes(32,'little') for i in wanted]
