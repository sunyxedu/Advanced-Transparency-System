"""Expose disjoint, freshly updated native Patricia gate regions through a complete topological minor."""

from collections import Counter
from math import comb
from pathlib import Path
import json
from random import Random

from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from packed_digit_runs import require
from rank_page_cover import Directory
from vindex_external_audit import U64, mpt_join, mpt_leaf, verify_lookup


AREA=Path("tmp/native-lifetime-minmax-2026-11-25/minor-history")


class Shape:
    def __init__(self,form,amount,seed):
        self.kids=[]
        self.parent=[]
        self.names=[]
        self.depth=[]
        self.rank=[]
        self.tip=[]
        rng=Random(seed)
        def make(tag,problem):
            if form=="stretched":
                height,connector=problem
                if connector:split=((0,False),(height,False))
                elif height:split=((height-1,height>1),(height-1,height>1))
                else:split=None
            elif form=="binomial":
                height,limit=problem
                split=None if not height or not limit else ((height-1,limit),(height-1,limit-1))
            else:
                if problem<2:
                    split=None
                else:
                    if form=="balanced":n=problem//2
                    elif form=="biased":n=max(1,problem*3//8)
                    else:n=rng.randint(max(1,problem//3),min(problem-1,2*problem//3+1))
                    split=n,problem-n
            children=() if split is None else (make(tag+b"0",split[0]),make(tag+b"1",split[1]))
            v=len(self.kids)
            self.kids.append(children)
            self.parent.append(None)
            self.depth.append(len(tag))
            self.names.append(None if children else tag or b"x")
            ranks=[self.rank[c] for c in children]
            self.rank.append(0 if not ranks else max(ranks)+int(ranks[0]==ranks[1]))
            self.tip.append(self.tip[children[0]] if children else v)
            for c in children:self.parent[c]=v
            return v
        self.root=make(b"",amount)
        self.slots=sum(not c for c in self.kids)
        self.height=max(self.depth)
        self.order=self.rank[self.root]
        require(self.slots<=sum(comb(self.height,i) for i in range(self.order+1)),"false rank/height leaf bound")
        self.embedded={}
        self.segments={}
        def embed(i,v,s):
            if not s:
                rep=self.tip[v]
            else:
                rep=v
                while min(self.rank[c] for c in self.kids[rep])<s-1:
                    rep=max(self.kids[rep],key=self.rank.__getitem__)
                    require(self.rank[rep]>=s,"lost complete binary minor")
            self.embedded[i]=rep
            if i>1:
                path=[]
                node=rep
                while node!=self.embedded[i//2]:
                    require(node is not None,"minor child outside original parent subtree")
                    path.append(node)
                    node=self.parent[node]
                self.segments[i]=path[::-1]
            if s:
                left,right=self.kids[rep]
                embed(2*i,left,s-1)
                embed(2*i+1,right,s-1)
        embed(1,self.root,self.order)
        cells=[v for seg in self.segments.values() for v in seg]
        require(len(set(cells))==len(cells),"overlapping minor edge segments")


def evaluate(tree,step,band):
    s=tree.order
    k=1<<s
    if s<=band:return None
    value=[]
    roots={}
    for v,children in enumerate(tree.kids):
        if children:
            left,right=children
            value.append(mpt_join(8*tree.depth[v]+7,value[left],value[right]))
        else:
            roots[v]=TreeHash.leaf(U64.pack(v))
            value.append(mpt_leaf(tree.names[v],roots[v]))
    initial=set(value)
    posting={}
    for i in range(k):
        leaf=tree.embedded[k+i]
        p=posting[leaf]=Directory(TreeHash,False)
        p.append_leaf(roots[leaf])
    changed=[-1]*len(value)
    charged=set()
    pins=set()
    hist=Counter()
    questions=regions=0
    largest_segment=max(map(len,tree.segments.values()))
    for t in range(4*k):
        slot=int(format(t%k,f"0{s}b")[::-1],2)
        v=tree.embedded[k+slot]
        post=posting[v]
        post.append_leaf(TreeHash.leaf(U64.pack(len(value)+t)))
        roots[v]=post.root()
        value[v]=mpt_leaf(tree.names[v],roots[v])
        changed[v]=t
        node=v
        wire=[]
        siblings=set()
        while tree.parent[node] is not None:
            p=tree.parent[node]
            left,right=tree.kids[p]
            other=left if node==right else right
            split=8*tree.depth[p]+7
            wire.append(varint(split)+value[other])
            siblings.add(other)
            value[p]=mpt_join(split,value[left],value[right])
            changed[p]=t
            node=p
        pins.add(value[tree.root])
        if t<k or t>=3*k or t%step:continue
        questions+=1
        verify_lookup(value[tree.root],tree.names[v],roots[v],b"".join(wire))
        for j in range(band,s,band):
            modulus=k>>j
            y=((k+slot)>>j)^1
            first=tree.segments[y][0]
            require(first in siblings,"minor sibling entrance missing from original transferable proof")
            threshold=t-step*modulus
            region=set()
            for a in range(band):
                active=[z for z in range(y<<a,(y+1)<<a) if changed[tree.embedded[z]]>threshold]
                require(len(active)==min(step,1<<a),"incorrect number of locally changed minor subtrees")
                for z in active:
                    for native in tree.segments[z]:
                        require(tree.kids[native] and changed[native]>threshold,"connector was not a newly born native gate")
                        region.add(native)
            require(first in region and all(c==first or tree.parent[c] in region for c in region),
                    "charged native words are not connected to the exposed sibling")
            digests={value[c] for c in region}
            require(len(digests)==len(region) and charged.isdisjoint(digests),"charged native gates repeat between bands or cuts")
            charged.update(digests)
            hist[len(region)]+=1
            regions+=1
    require(charged.isdisjoint(initial|pins|set(value)),"free initial, issued or final word charged to storage")
    return dict(keys=tree.slots,physical_height=tree.height,minor_height=s,odd_step=step,band=band,questions=questions,
                original_regions=regions,distinct_charged=len(charged),minimum_region=min(hist),
                virtual_minimum=sum(min(step,1<<a) for a in range(band)),longest_connector=largest_segment)


if __name__=="__main__":
    AREA.mkdir(parents=True,exist_ok=True)
    cases=[]
    for form,amount in (("balanced",256),("biased",1024),("mixed",1023),("binomial",(13,6)),("stretched",(7,False))):
        tree=Shape(form,amount,3)
        for step,band in ((1,2),(3,3),(5,4)):
            r=evaluate(tree,step,band)
            if r:cases.append(dict(shape=form,**r))
    require(any(r["distinct_charged"]>r["original_regions"]*r["virtual_minimum"] for r in cases),
            "test did not require authenticating contracted native edge paths")
    (AREA/"report.json").write_text(json.dumps(cases,indent=2)+"\n")
    print(len(cases),"native shapes and schedules,",sum(r["original_regions"] for r in cases),"original sibling roots")
