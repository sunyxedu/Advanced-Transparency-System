"""Three unchanged original ordered roots for per-key ranges and both immediate native boundary leaves."""

from bisect import bisect_left
from itertools import groupby
import json
from math import log2,sqrt

from alphabetic_group_history import History
from ct_cold_disclosure import TreeHash
from pascal_range_index import Layout,Node,exact_height,fork,optimal_split
from snapshot_hash_archive import Head,occurrence,read


class FrequencyLayout:
    def __init__(self,rows):
        base=sorted(rows)
        items=[(k,p) for k,p,_ in base]
        if any(a>=b for a,b in zip(items,items[1:])):
            raise ValueError('duplicate original occurrence')
        self.keys=[]
        self.groups=[]
        i=0
        for k,it in groupby(base,key=lambda v:v[0]):
            n=sum(1 for _ in it)
            self.keys.append(k)
            self.groups.append((i,i+n))
            i+=n
        nodes=[Node(j,j+1,occurrence(*v)) for j,v in enumerate(base)]
        def fit(start,n,limits):
            if n==1:
                return nodes[start]
            m,a,b=optimal_split(*limits,n)
            return fork(fit(start,m,a),fit(start+m,n-m,b))
        self.layouts=[]
        self.bits=[]
        for color in range(3):
            tree=History(fork)
            at=0
            for j in range(color,len(self.groups),3):
                lo,hi=self.groups[j]
                a,e=max(0,lo-1),min(len(base),hi+1)
                assert at<=a
                while at<a:
                    tree.append(nodes[at],0)
                    at+=1
                h=exact_height(e-a)
                tree.append(fit(a,e-a,(h,h,h)),h)
                at=e
            while at<len(base):
                tree.append(nodes[at],0)
                at+=1
            layout=Layout([])
            layout.rows,layout.keys,layout.count=base,items,len(base)
            layout.root=tree.root()
            layout.digest=TreeHash.empty if not base else layout.root.digest
            self.layouts.append(layout)
            self.bits.append(max(0,tree.size-1).bit_length())

    def for_key(self,k):
        return self.layouts[self.color(k)]

    def color(self,k):
        i=min(bisect_left(self.keys,k),max(0,len(self.keys)-1))
        return i%3

    def worst(self):
        directions=[v.directions() for v in self.layouts]
        maximum=0
        for i,(lo,hi) in enumerate(self.groups):
            q=directions[i%3][max(0,lo-1):min(self.layouts[0].count,hi+1)]
            previous=0
            for l,r in q:
                previous=max(previous,r)
                maximum=max(maximum,previous+l)
        return maximum


def check(sizes):
    labels=[2*j+1 for j,n in enumerate(sizes) for _ in range(n)]
    n=len(labels)
    raw=[i.to_bytes(4,'big') for i in range(n)]
    rows=[(k,i,TreeHash.leaf(raw[i])) for i,k in enumerate(labels)]
    layouts=FrequencyLayout(rows)
    tested=0
    for k in range(0,2*len(sizes)+1):
        view=layouts.for_key(k)
        queries=[(k,lo,hi,last) for lo,hi in ((0,n),(n//3,2*n//3),(0,min(n,1)),(n,n))
                 for last in (False,True)]
        head=Head(n,n,view.digest,None)
        answers=read(head,queries,view.prove(queries,raw))
        for (_,lo,hi,last),answer in zip(queries,answers,strict=True):
            truth=tuple((i,raw[i]) for i in range(lo,hi) if labels[i]==k)
            assert answer==(truth[-1:] if last else truth)
        tested+=len(queries)
    cost=layouts.worst()
    assert cost<=max(layouts.bits) and all(sorted(l.keys)==l.keys for l in layouts.layouts)
    return dict(groups=len(sizes),leaves=n,largest_key=max(sizes),all_interval_optimum=exact_height(n),
                weighted_log=log2(sum(w*sqrt(log2(w+2)) for w in sizes)),exact_worst_extended_key_ranges=cost,
                raw_queries=tested,layouts=[l.digest.hex() for l in layouts.layouts])


if __name__=='__main__':
    cases=[[1]*257,[1,11,1,1,25,1,1,1,7,11],[3]*63,[401]]
    print(json.dumps([check(v) for v in cases],sort_keys=True))
