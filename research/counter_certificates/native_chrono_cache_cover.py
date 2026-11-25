"""Reduce bipartite edge coverage to exact old RFC inclusion-cache augmentation on real repeated record blocks."""

from functools import lru_cache
from hashlib import sha256
from itertools import combinations
from struct import pack

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import Directory,split_size
from rfc_catalog_query import inclusion_path,verify_inclusion


class Witness:
    def __init__(self,rows,right_count):
        self.rows=[sorted(set(r)) for r in rows];m=len(rows)
        require(m>0 and all(r and all(0<=j<right_count for j in r) for r in self.rows),"invalid nonisolated left vertices")
        B=1<<max(1,(max(map(len,self.rows))-1).bit_length())
        C=m*(2*B-1);p=1<<(C+1).bit_length()
        self.unit=p-1;self.overhead=C
        W=2*B*p
        blocks=[[b'R'+pack('>II',j,k) for k in range(p)] for j in range(right_count)]
        def marker(i,c,pad):return bytes((ord('P') if pad else ord('M'),))+pack('>II',i,c)
        raw=[]
        for i,cols in enumerate(self.rows):
            for c in range(B):
                raw.extend(blocks[cols[c]] if c<len(cols) else [marker(i,c,True)]*p)
                raw.extend([marker(i,c,False)]*p)
            raw.extend([b'Z']*W)
        tree=Directory(TreeHash,True)
        for data in raw:tree.append_leaf(TreeHash.leaf(data))
        self.terms={};self.primitive=set()
        @lru_cache(None)
        def node(a,n):
            if n==1:
                value=TreeHash.leaf(raw[a]);self.primitive.add(value);return value
            t=split_size(n);l=node(a,t);r=node(a+t,n-t);v=TreeHash.join(l,r)
            require(self.terms.setdefault(v,(l,r))==(l,r),"unexpected native hash alias")
            return v
        self.left=[];self.right={};self.base=set();self.paths=[]
        for i,cols in enumerate(self.rows):
            first=2*W*i;end=first+2*W
            head=node(0,end);query=first+W
            path=inclusion_path(tree.at(end),query)
            verify_inclusion(end,query,TreeHash.leaf(b'Z'),head,path)
            mixed=node(first,W)
            require(path.count(mixed)==1,"missing complete graph-bearing native sibling")
            self.left.append(mixed);self.paths.append(path)
            self.base.update(v for v in path if v!=mixed)
            self.base.add(head)
            for c in range(B):
                self.base.add(node(first+(2*c+1)*p,p))
                if c<len(cols):
                    r=node(first+2*c*p,p)
                    require(self.right.setdefault(cols[c],r)==r,"different repeated right digest")
                else:self.base.add(node(first+2*c*p,p))
        self.base.update(self.primitive)
        require(self.base.isdisjoint([*self.left,*self.right.values()]),"donated one of the purchasing decisions")
        self.normal={}
        def mark(v,rep):
            if v in self.base:return
            if v in self.normal:
                require(self.normal[v]==rep,"a private region was reused by two different owners")
                return
            self.normal[v]=rep
            for child in self.terms[v]:mark(child,rep)
        for r in self.right.values():mark(r,r)
        def left(v,root):
            if v in self.base or v in self.normal:return
            self.normal[v]=root
            for ch in self.terms[v]:left(ch,root)
        for v in self.left:left(v,v)
        self.raw_count=len(raw);self.graph_edges=sum(map(len,self.rows))

    def total(self,extra):
        cost=0;stored=self.base|set(extra)
        for path in self.paths:
            computed=set()
            def visit(v):
                if v in computed or v in stored:return
                computed.add(v)
                for c in self.terms[v]:visit(c)
            for v in path:visit(v)
            cost+=len(computed)
        return cost

    def uncovered(self,normalized):
        return sum(self.left[i] not in normalized and self.right[j] not in normalized
                   for i,cols in enumerate(self.rows) for j in cols)


def check():
    from itertools import product
    from random import Random
    rng=Random(5819);histories=cache_sets=decisions=0
    # Cover all graphs on two left and three right vertices with nonisolated left endpoints.
    choices=[tuple(i for i in range(3) if mask>>i&1) for mask in range(1,8)]
    for graph in product(choices,repeat=2):
        w=Witness(graph,3);histories+=1
        candidates=sorted({*w.left,*w.right.values()});all_words=sorted(w.normal)
        for k in range(len(candidates)+1):
            optimum=min(w.total(s) for s in combinations(candidates,k))
            z=min(w.uncovered(set(s)) for s in combinations(candidates,k))
            assert z*w.unit<=optimum<=z*w.unit+w.overhead
            for t in range(w.graph_edges+1):
                assert (optimum<=(w.graph_edges-t)*w.unit+w.overhead)==(w.graph_edges-z>=t)
                decisions+=1
            for _ in range(12):
                arbitrary=rng.sample(all_words,min(len(all_words),k))
                normalize={w.normal[v] for v in arbitrary}
                assert len(normalize)<=len(arbitrary) and w.total(normalize)<=w.total(arbitrary)
                cache_sets+=1
    print(histories,"genuine RFC histories,",cache_sets,"arbitrary native subsets,",decisions,"equivalent edge-cover thresholds")


if __name__=='__main__':check()
