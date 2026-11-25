"""No prepaid private words: each queried genuine dummy record carries its previously completed outside labels."""

from functools import lru_cache
from itertools import combinations,product
from random import Random
from struct import pack

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import Directory,split_size
from rfc_catalog_query import inclusion_path,verify_inclusion


class Addresses:
    def __init__(self,n):self.n=n
    @staticmethod
    def subroot(a,n):return a,n


def instance(graph):
    m=len(graph);D=max(max(r) for r in graph)+1;B=1<<max(1,(max(map(len,graph))-1).bit_length())
    p=2
    while True:
        W=2*B*p;C=m*((2*B-1)+2*B*p.bit_length()+W.bit_length()+1)
        A=2*p-1
        if A>C:break
        p*=2
    tree=Directory(TreeHash,True)
    blocks=[[b'R'+pack('>II',j,k) for k in range(p)] for j in range(D)]
    rows=[];terms={};left=[];right={};paths=[];outside=set();term_owner={};mixed=set()
    def append(data):
        rows.append(data);tree.append_leaf(TreeHash.leaf(data))
    @lru_cache(None)
    def node(a,n):
        if n==1:
            h=TreeHash.leaf(rows[a]);terms.setdefault(h,());return h
        t=split_size(n);l=node(a,t);r=node(a+t,n-t);h=TreeHash.join(l,r)
        assert terms.setdefault(h,(l,r))==(l,r);return h
    def owner(a,n,label):
        h=node(a,n)
        assert term_owner.setdefault(h,label)==label
        if n>1:owner(a,n//2,label);owner(a+n//2,n//2,label)
    for i,neighbors in enumerate(graph):
        first=2*i*W
        for c in range(B):
            sequence=blocks[neighbors[c]] if c<len(neighbors) else [b'P'+pack('>II',i,c)]*p
            for x in sequence:append(x)
            for _ in range(p):append(b'M'+pack('>II',i,c))
            if c<len(neighbors):
                j=neighbors[c];base=first+2*c*p;h=node(base,p)
                assert right.setdefault(j,h)==h
                owner(base,p,('right',j))
                # All proper ancestors of the whole X_j through Y_i contain this edge's private marker.
                for high in range((2*p).bit_length()-1,W.bit_length()):
                    width=1<<high;at=base//width*width
                    mixed.add((i,at,width))
        y=node(first,W);left.append(y)
        pos=first+W;end=pos+W
        old=[(a,n) for a,n in inclusion_path(Addresses(end),pos) if a+n<=first]
        values=[node(a,n) for a,n in old]
        document=b'Zhead'+pack('>II',i,len(values))+b''.join(values)
        append(document)
        for _ in range(W-1):append(b'Zfill')
        # Read the earlier native words back from the actual included bytes, rather than a private table.
        count=int.from_bytes(rows[pos][9:13],'big')
        parsed=[rows[pos][13+32*j:45+32*j] for j in range(count)]
        assert parsed==values
        outside.update(parsed)
        root=tree.at(end).root
        path=tuple(node(a,n) for a,n in inclusion_path(Addresses(end),pos))
        verify_inclusion(end,pos,TreeHash.leaf(document),root,path)
        assert path.count(y)==1
        paths.append(path)
    for i,a,n in mixed:
        v=node(a,n);assert term_owner.setdefault(v,('left',i))==('left',i)
    assert not (set(term_owner)&outside)
    def cost(kept):
        calls=0
        for path in paths:
            seen=set()
            def expand(v):
                if v in seen or v in kept or v in outside:return
                seen.add(v)
                for ch in terms[v]:expand(ch)
            for h in path:expand(h)
            calls+=len(seen)
        return calls
    return left,right,term_owner,terms,cost,A,C,len(rows)


def main():
    rng=Random(317);tests=queries=thresholds=0
    graphs=[[(0,1),(1,2),(0,2)],[(0,),(0,),(0,)],[(0,1,2),(0,),(1,2)],[(0,1),(0,1)]]
    for g in graphs:
        left,right,owner,terms,cost,A,C,size=instance(g)
        word={**{('left',i):v for i,v in enumerate(left)},**{('right',i):v for i,v in right.items()}}
        def uncovered(choose):
            return sum(('left',i) not in choose and ('right',j) not in choose for i,neighbors in enumerate(g) for j in neighbors)
        for k in range(len(word)+1):
            choices=list(map(set,combinations(word,k)))
            costs=[cost({word[x] for x in selected}) for selected in choices];queries+=len(costs)
            z=min(map(uncovered,choices));t=sum(map(len,g))
            for target in range(t+1):
                assert (min(costs)<=(t-target)*A+C)==(t-z>=target)
                thresholds+=1
            for _ in range(27):
                arbitrary=set(rng.sample(list(terms),k))
                chosen={owner[h] for h in arbitrary if h in owner}
                assert len(chosen)<=k and cost(arbitrary)>=A*uncovered(chosen)
                tests+=1
        assert size>0
    print(queries,"genuine vertex purchases,",tests,"unrestricted native subsets,",thresholds,"threshold equivalences with no base cache")


if __name__=='__main__':main()
