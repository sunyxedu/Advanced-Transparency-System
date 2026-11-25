"""Current ordered birth catalogue with true old-gap searches and bulk persistent-free 2--3 splits."""

from bisect import bisect_left
from dataclasses import dataclass

from backward_radix_rows import natural
from backward_radix_service import LiteralProjection
from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import Directory
from vindex_external_audit import U64


def ordered_names(keys):
    names=list(keys)
    require(all(type(k) is bytes and len(k)<0xffffffff for k in names),"invalid literal bytes")
    if all(a<=b for a,b in zip(names,names[1:])):return names
    result=[]
    pending=[(0,names)]
    while pending:
        depth,group=pending.pop()
        if len(group)<2:
            result.extend(group)
            continue
        buckets={}
        for k in group:
            if depth==len(k):result.append(k)
            else:buckets.setdefault(k[depth],[]).append(k)
        for c in sorted(buckets,reverse=True):pending.append((depth+1,buckets[c]))
    return result


def ordered_slots(slots):
    """Order dense integers without paying a comparison sort for a nearly full release."""
    values=list(slots)
    if all(a<=b for a,b in zip(values,values[1:])):return values
    width=max(1,(len(values)-1).bit_length())
    mask=(1<<width)-1
    for low in range(0,max(values).bit_length(),width):
        buckets=[[] for _ in range(mask+1)]
        for s in values:buckets[(s>>low)&mask].append(s)
        values=[s for group in buckets for s in group]
    return values


@dataclass(frozen=True,slots=True)
class Node:
    low:bytes
    high:bytes
    birth:int
    children:tuple


def leaf(k,t):return Node(k,k,t,())


def pack(nodes):
    """One or more 2--3 parents. All children have the same height."""
    total=len(nodes)
    require(total>=2,"unary internal birth node")
    widths=[3]*(total//3)
    if total%3==1:
        widths[-1:]=[2,2]
    elif total%3==2:widths.append(2)
    parents=[]
    at=0
    for n in widths:
        seq=tuple(nodes[at:at+n])
        parents.append(Node(seq[0].low,seq[-1].high,min(c.birth for c in seq),seq))
        at+=n
    return parents


class Names:
    def __init__(self):
        self.root=None

    def prior_many(self,keys):
        result={}
        def walk(node,a,b,previous):
            if a==b:return
            if node is None or not node.children:
                for k in keys[a:b]:
                    result[k]=previous if node is None or k<node.low else node.low
                return
            lo=a
            for i,child in enumerate(node.children):
                hi=bisect_left(keys,node.children[i+1].low,lo,b) if i+1<len(node.children) else b
                walk(child,lo,hi,previous)
                previous,lo=child.high,hi
        walk(self.root,0,len(keys),None)
        return result

    def insert(self,keys,ids):
        if not keys:return
        def expand(v,a,b):
            if a==b:return [v]
            if not v.children:
                at=bisect_left(keys,v.low,a,b)
                require(at==b or keys[at]!=v.low,"duplicate old literal birth")
                return [*[leaf(k,ids[k]) for k in keys[a:at]],v,*[leaf(k,ids[k]) for k in keys[at:b]]]
            children=[]
            lo=a
            for i,child in enumerate(v.children):
                hi=bisect_left(keys,v.children[i+1].low,lo,b) if i+1<len(v.children) else b
                children.extend(expand(child,lo,hi))
                lo=hi
            return pack(children)
        nodes=expand(self.root,0,len(keys)) if self.root else [leaf(k,ids[k]) for k in keys]
        while len(nodes)>1:nodes=pack(nodes)
        self.root=nodes[0]

    def previous(self,key,cutoff):
        node=self.root
        candidates=[]
        while node is not None:
            if node.birth>cutoff or key<node.low:break
            if not node.children:return node.low
            live=[child for child in node.children if child.low<=key and child.birth<=cutoff]
            if not live:break
            candidates.extend(live[:-1])
            node=live[-1]
        if candidates:
            node=candidates[-1]
            while node.children:node=next(c for c in reversed(node.children) if c.birth<=cutoff)
            return node.low
        return None


class Projection(LiteralProjection):
    def __init__(self):
        super().__init__()
        self.ordered=Names()

    def update_literals(self,end,groups):
        require(natural(end) and end>=self.ends[-1] and isinstance(groups,dict),"invalid raw source calendar")
        names=ordered_names(groups)
        start=self.ends[-1]
        for k in names:
            ps=groups[k]
            require(isinstance(ps,(tuple,list)) and ps and all(natural(p) and start<=p<end for p in ps)
                    and all(a<b for a,b in zip(ps,ps[1:])),"unordered or out-of-range source row")
        new=[k for k in names if k not in self.ids]
        require(natural(len(self.names)+len(new)),"source slot allocation exceeds the index")
        before=self.ordered.prior_many(new)
        dirty=set()
        tails={}
        for k in new:
            pred=before[k]
            p=tails.get(pred,self.ids[pred])
            s=len(self.names);self.ids[k]=s
            self.names.append(k);self.following.append(self.following[p]);self.following[p]=k
            self.positions.append([]);self.postings.append(Directory(TreeHash,True))
            dirty.add(p);tails[pred]=s
        self.ordered.insert(new,self.ids)
        for k in names:
            s=self.ids[k];ps=groups[k]
            self.positions[s].extend(ps)
            for p in ps:self.postings[s].append_leaf(TreeHash.leaf(U64.pack(p)))
            dirty.add(s)
        return dirty

    def old_hints(self,groups):
        names=ordered_names(groups)
        before=self.ordered.prior_many(names)
        hints={}
        for k in names:
            pred=before[k];s=self.ids[pred]
            if s not in hints:hints[s]=[s,self.current[s].wire(),[]]
            if pred==k and self.postings[s].count.bit_count()>1:
                hints[s][2]=[v for v in reversed(self.postings[s].peaks) if v is not None]
        return [hints[s] for s in ordered_slots(hints)]
