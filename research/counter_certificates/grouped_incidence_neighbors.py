"""Separator-free native forks with strictly verified predecessor ownership for batch insertions."""

from bisect import bisect_left
from collections import Counter
from hashlib import sha256

from ct_semantic_index import key_bytes
from external_prefix_caps import decode,encode
from grouped_incidence_avl import Action,Tree,Pin,height
from incidence_merkle import EMPTY,digest,is_hash,opaque
from packed_digit_runs import require


class Bare(Tree):
    def hashed(self,work):
        if self.cached is None:
            a,b=self.left,self.right
            self.cached=sha256(b"GrpAvN01"+bytes([a.h,b.h])+a.hashed(work)+b.hashed(work)).digest()
            work["fork_hashes"]+=1
        return self.cached


class Batch(Action):
    def __init__(self,source,stage,provided=None):
        super().__init__(source,stage,provided)
        self.received=None;self.replacements={}

    def fork(self,a,cut,b):
        require(a is not None and b is not None and abs(a.h-b.h)<=1,"unbalanced new fork")
        self.work["transient_forks"]+=1
        return Bare(1+max(a.h,b.h),cut,left=a,right=b,stage=self.stage)

    def cluster(self,items,lo,hi):
        if hi-lo==1:return items[lo]
        mid=(lo+hi)//2
        # An untrusted writer-side locator. The verifier checks ordinal adjacency.
        return self.fork(self.cluster(items,lo,mid),items[mid].name,self.cluster(items,mid,hi))

    def update(self,v,lo,hi):
        if lo==hi:return v
        if v is not None and v.h==1:self.replacements[v]=(lo,hi)
        if self.received is None or v is None or v.h==1:
            return super().update(v,lo,hi)
        self.open(v)
        k=lo+self.received.get(v.left,0)
        require(lo<=k<=hi,"incorrect old ownership")
        return self.join(self.update(v.left,lo,k),v.name,self.update(v.right,k,hi))

    def neighbors(self,v,next_subtree=None):
        if v is None or v not in self.opened:return
        if v.h>1:
            self.neighbors(v.left,v.right);self.neighbors(v.right,next_subtree)
            return
        which=self.replacements.get(v)
        if which is None or self.keys[which[1]-1]<=v.name or next_subtree is None:return
        x=next_subtree
        while True:
            self.opened.add(x)
            if x.h==1:break
            x=x.left

    def assign(self,old,tokens):
        counts={};offset=0
        for i,v in enumerate(tokens):
            if v.name is None:continue
            first=offset
            if i>0 and offset<len(self.keys):
                require(self.keys[offset]>=v.name,"unproven owner for a source key")
            peer=tokens[i+1] if i+1<len(tokens) else None
            while offset<len(self.keys):
                k=self.keys[offset]
                if peer is not None and (k>=peer.name if peer.name is not None else k>v.name): break
                offset+=1
            counts[v]=offset-first
        require(offset==len(self.keys),"unassigned source names or missing genuine successor")
        def total(v):
            if v.h==1 or v.name is None:return counts.get(v,0)
            counts[v]=total(v.left)+total(v.right)
            return counts[v]
        total(old)
        self.received=counts


def cut(v,opened,act,names):
    if v not in opened:return [v.h,v.cached]
    if v.h>1:return [2,cut(v.left,opened,act,names),cut(v.right,opened,act,names)]
    return ([0,names[v.name],v.n] if v.name in act.which else [0,names[v.name],v.n,digest(v.post)])


def old_tree(data,names,act,tokens):
    if len(data)==2:
        h,w=data
        require(type(h) is int and 0<h<128 and is_hash(w) and w!=EMPTY,"bad native side reference")
        v=Tree(h,cached=w);tokens.append(v);return v
    if data[0]==2:
        require(len(data)==3,"malformed actual old fork")
        a=old_tree(data[1],names,act,tokens);b=old_tree(data[2],names,act,tokens)
        require(abs(a.h-b.h)<=1,"old subtree not AVL")
        return Bare(1+max(a.h,b.h),b"",left=a,right=b)
    require(data[0]==0 and type(data[1]) is int and 0<=data[1]<len(names),"unknown old named leaf")
    k=names[data[1]];n=data[2]
    require(type(n) is int and 0<n<1<<64,"bad old occurrence count")
    if k in act.which:
        require(len(data)==3,"extra old posting root")
        i=act.which[k];act.apply_post(i,n);p=act.old_posts[i][1]
    else:
        require(len(data)==4,"missing genuine posting root")
        p=opaque(data[3])
    v=Tree(1,k,n,p);tokens.append(v);return v


def epoch(pin,source,*,old=None,wire=None,stage=1):
    make=wire is None
    if not source:
        require(make or wire==b"","unused native update")
        return pin,old,b"",{}
    if make: act=Batch(source,stage)
    else:
        tag,literals,proof,postings=decode(wire)
        require(tag==b"GAvAdj01" and len(postings)==len(source) and all(key_bytes(k) for k in literals)
                and literals==sorted(set(literals)),"unrelated adjacent-key batch")
        act=Batch(source,stage,postings)
        require(set(literals).isdisjoint(act.keys),"redundant old key")
        tokens=[]
        old=old_tree(proof,act.keys+literals,act,tokens) if proof is not None else None
        checked=Counter()
        require(height(old)==pin.height and (old.hashed(checked) if old else EMPTY)==pin.root,"wrong held AVL root")
        if old is not None: act.assign(old,tokens)
    require(all(values[0][0]>=pin.through for _,_,values in act.groups),"not an append to original source")
    result=act.update(old,0,len(act.keys))
    require(len(act.rows)==len(act.groups),"lost an approved key")
    work=Counter();h=result.hashed(work);act.work.update(work)
    through=max(pin.through,max(v[-1][0]+1 for _,_,v in act.groups))
    new=Pin(through,pin.keys+act.work["births"],pin.touches+len(source),pin.occurrences+act.work["post_atoms"],result.h,h)
    if make:
        before=len(act.opened);act.neighbors(old)
        act.work["neighbor_extras"]=len(act.opened)-before
        literals=sorted({v.name for v in act.opened if v.h==1}-set(act.keys))
        ids={k:i for i,k in enumerate([*act.keys,*literals])}
        proof=cut(old,act.opened,act,ids) if old else None
        wire=encode([b"GAvAdj01",literals,proof,[act.old_posts[i][2] for i in range(len(source))]])
        act.work["authenticated_old_nodes"]=len(act.opened)
    else:
        act.work["old_row_hashes"]=checked["row_hashes"];act.work["old_fork_hashes"]=checked["fork_hashes"]
        act.work["authenticated_old_nodes"]=sum(checked.values())
        act.work["neighbor_extras"]=sum(checked.values())-len(act.opened)
    return new,result,wire,dict(act.work)
