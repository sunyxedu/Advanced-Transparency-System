"""One cumulative leaf-oriented ordered AVL map with native left-fold occurrence postings."""

from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256

from ct_semantic_index import key_bytes
from external_prefix_caps import encode,decode
from incidence_directory import classify,key_id
from incidence_merkle import EMPTY,digest,is_hash,opaque,post_parts,posting_transition,word
from packed_digit_runs import require


def height(v):
    return 0 if v is None else v.h


@dataclass(frozen=True,slots=True)
class Pin:
    through:int
    keys:int
    touches:int
    occurrences:int
    height:int
    root:bytes

    def __post_init__(self):
        require(all(type(v) is int and 0<=v<1<<64 for v in
                    (self.through,self.keys,self.touches,self.occurrences)) and
                self.keys<=self.touches<=self.occurrences and type(self.height) is int and 0<=self.height<128
                and bool(self.keys)==bool(self.height)==bool(self.through)==bool(self.occurrences)
                and is_hash(self.root) and (self.root!=EMPTY)==bool(self.keys),"bad native AVL pin")

    def fields(self):
        return [self.through,self.keys,self.touches,self.occurrences,self.height,self.root]

    def seal(self):
        return sha256(b"GrpAvPin"+b"".join(word(v) for v in self.fields()[:4])+bytes([self.height])+self.root).digest()


GENESIS=Pin(0,0,0,0,0,EMPTY)


class Tree:
    __slots__=("h","name","n","post","left","right","stage","cached")

    def __init__(self,h,name=None,n=0,post=None,left=None,right=None,stage=0,cached=None):
        self.h,self.name,self.n,self.post=h,name,n,post
        self.left,self.right,self.stage,self.cached=left,right,stage,cached

    def hashed(self,work):
        if self.cached is not None: return self.cached
        if self.h==1:
            self.cached=sha256(b"GrpAvRow"+key_id(self.name)+word(self.n)+digest(self.post)).digest()
            work["row_hashes"]+=1
        else:
            a,b=self.left,self.right
            self.cached=sha256(b"GrpAvB01"+key_id(self.name)+bytes([a.h,b.h])+a.hashed(work)+b.hashed(work)).digest()
            work["fork_hashes"]+=1
        return self.cached


class Action:
    def __init__(self,source,stage,provided=None):
        self.groups=classify(source)
        self.keys=[k for k,_,_ in self.groups]
        self.which={k:i for i,k in enumerate(self.keys)}
        self.stage=stage;self.provided=provided
        self.opened=set();self.old_posts={};self.rows={}
        self.work=Counter()

    def open(self,v):
        require(v.name is not None,"missing old native AVL opening")
        if v.stage<self.stage: self.opened.add(v)
        return v

    def fork(self,a,cut,b):
        require(a is not None and b is not None and abs(a.h-b.h)<=1,"illegal AVL fork")
        self.work["transient_forks"]+=1
        return Tree(max(a.h,b.h)+1,cut,left=a,right=b,stage=self.stage)

    def balance(self,a,cut,b):
        if a.h>b.h+1:
            v=self.open(a);l,r=v.left,v.right
            if l.h>=r.h:
                return self.fork(l,v.name,self.fork(r,cut,b))
            w=self.open(r)
            return self.fork(self.fork(l,v.name,w.left),w.name,self.fork(w.right,cut,b))
        if b.h>a.h+1:
            v=self.open(b);l,r=v.left,v.right
            if r.h>=l.h:
                return self.fork(self.fork(a,cut,l),v.name,r)
            w=self.open(l)
            return self.fork(self.fork(a,cut,w.left),w.name,self.fork(w.right,v.name,r))
        return self.fork(a,cut,b)

    def join(self,a,cut,b):
        if a.h>b.h+1:
            v=self.open(a)
            return self.balance(v.left,v.name,self.join(v.right,cut,b))
        if b.h>a.h+1:
            v=self.open(b)
            return self.balance(self.join(a,cut,v.left),v.name,v.right)
        return self.fork(a,cut,b)

    def apply_post(self,i,n,old=None):
        if i in self.rows:
            require(self.old_posts[i][0]==n,"inconsistent previous per-key count")
            return self.rows[i]
        name,_,values=self.groups[i]
        if self.provided is None:
            parts=post_parts(old,n,len(values)) if n else []
            proof=b"".join(digest(v) for v in parts)
        else:
            blob=self.provided[i]
            require(type(blob) is bytes and len(blob)%32==0,"truncated posting cut")
            parts=[opaque(blob[j:j+32]) for j in range(0,len(blob),32)]
            proof=blob
        prior,post,joins=posting_transition(n,values,parts)
        if self.provided is None:
            require(digest(prior)==digest(old),"different original native posting")
        self.work["post_joins"]+=joins
        self.work["post_atoms"]+=len(values)
        self.work["post_words"]+=len(parts)
        self.work["births"]+=int(not n)
        self.old_posts[i]=(n,prior,proof)
        self.rows[i]=Tree(1,name,n+len(values),post,stage=self.stage)
        return self.rows[i]

    def cluster(self,items,lo,hi):
        if hi-lo==1: return items[lo]
        mid=(lo+hi)//2
        left_key,right_key=items[mid-1].name,items[mid].name
        common=0
        while common<len(left_key) and left_key[common]==right_key[common]: common+=1
        # B+ separator truncation. Every actual left key is strictly below this
        # prefix and every actual right key is at least this prefix.
        fence=right_key[:common+1]
        return self.fork(self.cluster(items,lo,mid),fence,self.cluster(items,mid,hi))

    def update(self,v,lo,hi):
        if lo==hi: return v
        if v is not None:
            self.open(v)
            if v.h>1:
                split=bisect_left(self.keys,v.name,lo,hi)
                a=self.update(v.left,lo,split)
                b=self.update(v.right,split,hi)
                return self.join(a,v.name,b)
        # All routed updates are in one old leaf gap. Replace that leaf at most once.
        items=[]
        if v is not None: at=bisect_left(self.keys,v.name,lo,hi)
        else: at=hi
        for i in range(lo,hi):
            if i==at and self.keys[i]==v.name:
                items.append(self.apply_post(i,v.n,v.post));v=None
            else:
                if i==at and v is not None: items.append(v);v=None
                items.append(self.apply_post(i,0))
        if v is not None: items.append(v)
        return self.cluster(items,0,len(items))


def _cut(cur,touched,action,names):
    if cur not in touched: return [cur.h,cur.cached]
    j=names[cur.name]
    if cur.h==1:
        return [0,j,cur.n] if cur.name in action.which else [0,j,cur.n,digest(cur.post)]
    return [1,j,_cut(cur.left,touched,action,names),_cut(cur.right,touched,action,names)]


def _open(node,names,act):
    require(type(node) is list,"invalid old AVL framing")
    if len(node)==2:
        h,hash_value=node
        require(type(h) is int and 0<h<128 and is_hash(hash_value) and hash_value!=EMPTY,"invalid opaque old AVL ref")
        return Tree(h,cached=hash_value)
    require(len(node) in (3,4) and type(node[1]) is int and 0<=node[1]<len(names),"invalid revealed old AVL ref")
    k=names[node[1]]
    if node[0]==0:
        n=node[2]
        require(type(n) is int and 0<n<1<<64,"invalid old posting count")
        if k in act.which:
            require(len(node)==3,"duplicate old posting digest")
            i=act.which[k];act.apply_post(i,n);before=act.old_posts[i][1]
        else:
            require(len(node)==4,"missing old posting digest");before=opaque(node[3])
        return Tree(1,k,n,before)
    require(node[0]==1 and len(node)==4,"truncated old fork")
    left=_open(node[2],names,act);right=_open(node[3],names,act)
    require(abs(left.h-right.h)<=1,"unbalanced old fork")
    return Tree(1+max(left.h,right.h),k,left=left,right=right)


def epoch(pin,source,*,old=None,wire=None,stage=1):
    """Propose or verify a batch patch. A verifier receives only the held pin, true source rows and this wire."""
    make=wire is None
    if not source:
        require(make or wire==b"","unused empty-frame update")
        return pin,old,b"",{}
    if make: act=Action(source,stage)
    else:
        tag,literals,proof,postings=decode(wire)
        require(tag==b"GAvUpd01" and type(postings) is list and len(postings)==len(source)
                and all(key_bytes(k) for k in literals) and literals==sorted(set(literals)),"malformed grouped update")
        act=Action(source,stage,postings)
        require(set(literals).isdisjoint(act.keys),"redundant disclosed key")
        names=act.keys+literals
        old=None if proof is None else _open(proof,names,act)
        checked=Counter()
        require(height(old)==pin.height and (old.hashed(checked) if old else EMPTY)==pin.root,"incorrect prior directory")
    require(all(values[0][0]>=pin.through for _,_,values in act.groups),"source overlaps previous raw records")
    new=act.update(old,0,len(act.keys))
    require(len(act.rows)==len(act.groups),"lost authorized source key")
    digest_work=Counter()
    actual=new.hashed(digest_work)
    through=max(pin.through,max(values[-1][0]+1 for _,_,values in act.groups))
    next_pin=Pin(through,pin.keys+act.work["births"],pin.touches+len(act.groups),
                 pin.occurrences+act.work["post_atoms"],new.h,actual)
    if make:
        literals=sorted({v.name for v in act.opened}-set(act.keys))
        names={k:i for i,k in enumerate([*act.keys,*literals])}
        proof=_cut(old,act.opened,act,names) if old else None
        wire=encode([b"GAvUpd01",literals,proof,[act.old_posts[i][2] for i in range(len(act.groups))]])
    else:
        require(all(v.name is not None for v in act.opened),"used opaque material")
        act.work.update({"old_row_hashes":checked["row_hashes"],"old_fork_hashes":checked["fork_hashes"]})
    act.work.update(digest_work)
    act.work["authenticated_old_nodes"]=len(act.opened)
    return next_pin,new,wire,dict(act.work)
