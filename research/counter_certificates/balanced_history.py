"""Buffered authenticated B+ tree with source-derived posting histories and full-key range separators."""

from bisect import bisect_right
from dataclasses import dataclass
from hashlib import sha256
from random import Random
from struct import pack

import checkpoint_buffer as buf
import checkpoint_routing as routing
from ct_cold_disclosure import TreeHash
import deferred_terminal as bucket
from nested_buffer import Layout
import nested_postings as hist
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path,inclusion_root
import stable_prefix_order
from terminal_bucket_log import sorted_merge
from vindex_history import digest


EMPTY=sha256(b"BALNONE1").digest()


class Profile:
    empty_buffer=buf.EMPTY
    buffer_count=staticmethod(buf.count)
    advance_buffer=buf.advance
    lookup_buffer=buf.lookup

    def new_buffer(self,rng,degree=None):
        return buf.Archive(self,rng)

    def terminal_store(self,entries):
        return bucket.Archive(self.bucket,entries)

    def terminal_merge(self,state,incoming,change):
        return bucket.merge(self.bucket,state,incoming,change,ordered=True)

    def terminal_lookup(self,state,key,opening):
        return bucket.lookup(self.bucket,state,key,opening)

    def forward(self,buffer,rows,take):
        closed,change=buffer.discharge(rows[:take])
        return remaining(self,closed,rows[take:],hist.Node.branch),change

    def check_forward(self,state,rows,take,change,degree):
        closed=self.close_buffer(state,rows[:take],change,degree)
        return remaining(self,closed,rows[take:],hist.join)

    def generation_size(self,degree):
        return self.layout.capacity

    def key_order(self,keys):
        return stable_prefix_order.indices(keys,self.width,self.layout.bits)

    def order_rows(self,rows):
        rows=list(rows)
        keys=[key for key,_ in rows]
        return [rows[i] for i in self.key_order(keys)]

    def close_buffer(self,state,rows,proof,degree):
        return buf.close(self,state,rows,proof)

    @staticmethod
    def min_tags(capacity):
        return 3*(capacity-1).bit_length()+1

    def __init__(self,width=256,bits=2,capacity=4,tags=40,terminal_capacity=16):
        require(type(bits) is int and 2<=bits<16 and (1<<bits)<=capacity<1<<16
                and tags>=self.min_tags(capacity),"invalid balanced occupancy or tag width")
        self.width,self.bits,self.arity=width,bits,1<<bits
        self.word_bytes=(width+7)//8
        self.layout=Layout(width,capacity,tags,1)
        self.cutoff,self.literal_bits=min(capacity,2*bits),min(8,tags)
        self.bucket=bucket.Layout(width,terminal_capacity)
        self.limit=1 << width
        self.ordered_closures=True
        self.domain=b"BALPAGE1"+pack(">HHHHH",width,bits,capacity,tags,terminal_capacity)

    def word(self,key):
        return routing.packed(key,self.width)

    def local_bytes(self,state):
        return routing.local_bytes(self,state)

    def page(self,rank,n,local,children):
        require(0<rank<1<<16 and 2<=n<=self.arity and digest(children),"bad internal header")
        return sha256(self.domain+pack(">HH",rank,n)+self.local_bytes(local)+children).digest()

    def edge(self,index,lo,hi,h):
        require(0<=index<self.arity and 0<=lo<hi<=self.limit and digest(h),"bad child range")
        high=b"\0" if hi==self.limit else b"\1"+self.word(hi)
        return TreeHash.leaf(b"BALEDGE1"+pack(">H",index)+self.word(lo)+high+h)


def groups(items,capacity):
    count=(len(items)+capacity-1)//capacity
    require(count>0,"cannot partition an empty node")
    small,extra=divmod(len(items),count)
    offset=0
    for i in range(count):
        end=offset+small+(i<extra)
        yield items[offset:end]
        offset=end


def bounds(edges,i,hi):
    return edges[i][0],edges[i+1][0] if i+1<len(edges) else hi


def edge_tree(p,lo,hi,edges,retain=False):
    require(2<=len(edges)<=p.arity and edges[0][0]==lo,"invalid child count or leading boundary")
    tree=Directory(TreeHash,retain)
    for i,(_,h) in enumerate(edges):
        left,right=bounds(edges,i,hi)
        tree.append_leaf(p.edge(i,left,right,h))
    return tree


def ranges(rows,edges,hi):
    offset=0
    for i in range(len(edges)):
        lo,right=bounds(edges,i,hi)
        end=offset
        while end<len(rows) and rows[end][0]<right:
            require(lo<=rows[end][0],"entry below its child range")
            end+=1
        yield i,lo,right,rows[offset:end]
        offset=end
    require(offset==len(rows),"entry above last child")


def remaining(p,closed,rest,join):
    ordered=sorted_merge(p.order_rows(closed),rest)
    return bucket.grouped_in_order(ordered,join)


@dataclass(frozen=True,slots=True)
class LeafStep:
    state: object
    change: object


@dataclass(frozen=True,slots=True)
class PageStep:
    rank: int
    n: int
    local: object
    edges: object
    change: object
    calls: tuple


class Leaf:
    rank=0

    def __init__(self,p,entries=()):
        self.store=p.terminal_store(entries)
        self.hash=self.store.state.seal(p.bucket) if entries else EMPTY


class Page:
    def __init__(self,p,rng,rank,lo,hi,children):
        self.rank=rank
        self.local=p.new_buffer(rng,len(children))
        self.children=children
        self.lows=[k for k,_ in children]
        self.edges=tuple((k,n.hash) for k,n in children)
        self.table=edge_tree(p,lo,hi,self.edges,True)
        self.edge_root=self.table.root()
        self.hash=p.page(rank,len(children),self.local.state,self.edge_root)


def pages(p,lo,hi,children,rank,make):
    parts=list(groups(children,p.arity))
    result=[]
    for i,part in enumerate(parts):
        left=part[0][0]
        right=parts[i+1][0][0] if i+1<len(parts) else hi
        result.append((left,make(rank,left,right,part)))
    require(result[0][0]==lo,"leading range changed")
    return result


class Archive:
    def __init__(self,p,rng=None):
        self.p,self.rng=p,Random(0) if rng is None else rng
        self.top=Leaf(p)

    @property
    def root(self):
        return self.top.hash

    def make(self,rank,lo,hi,kids):
        return Page(self.p,self.rng,rank,lo,hi,kids)

    def insert(self,node,lo,hi,rows):
        p=self.p
        if node.rank==0:
            previous=node.store.state
            change,entries=node.store.add_packet(rows,ordered=True)
            if change is None:
                node.hash=node.store.state.seal(p.bucket)
                return [(lo,node)],LeafStep(previous,None)
            result=[]
            for group in groups(entries,p.bucket.capacity):
                result.append((group[0][0] if result else lo,Leaf(p,group)))
            return result,LeafStep(previous,change)
        previous=node.local.state
        n=len(node.children)
        take=p.generation_size(n)-p.buffer_count(previous)
        if len(rows)<take:
            old=node.edge_root
            change=node.local.advance(rows)
            node.hash=p.page(node.rank,n,node.local.state,old)
            return [(lo,node)],PageStep(node.rank,n,previous,old,change,())
        forwarded,change=p.forward(node.local,rows,take)
        kids,calls=[],[]
        for i,left,right,part in ranges(forwarded,node.children,hi):
            if part:
                replacements,op=self.insert(node.children[i][1],left,right,part)
                kids.extend(replacements)
                calls.append(op)
            else:
                kids.append(node.children[i])
        proof=PageStep(node.rank,n,previous,node.edges,change,tuple(calls))
        return pages(p,lo,hi,kids,node.rank,self.make),proof

    def add(self,rows):
        rows=self.p.order_rows(rows)
        if not rows:
            return None
        require(all(0<=k<self.p.limit for k,_ in rows) and all(a[0]<b[0] for a,b in zip(rows,rows[1:])),
                "source packet must have distinct full keys")
        result,proof=self.insert(self.top,0,self.p.limit,rows)
        while len(result)>1:
            result=pages(self.p,0,self.p.limit,result,result[0][1].rank+1,self.make)
        self.top=result[0][1]
        return proof

    def open_heads(self,key):
        p=self.p
        require(0<=key<p.limit,"invalid query key")
        node=self.top
        upper,heads=[],[]
        lo,hi=0,p.limit
        while node.rank:
            i=bisect_right(node.lows,key)-1
            left,right=bounds(node.children,i,hi)
            local,values=node.local.lookup(key)
            path=inclusion_path(node.table.at(len(node.children)),i)
            upper.append(Frame(node.rank,len(node.children),node.local.state,local,i,left,right,path))
            heads.append(values)
            lo,hi=left,right
            node=node.children[i][1]
        if node.hash==EMPTY:
            terminal=None
            values=()
        else:
            proof,values=node.store.open(key)
            terminal=(node.store.state,proof)
        ordered=list(values)
        for part in reversed(heads):
            ordered.extend(part)
        return tuple(upper),terminal,tuple(ordered)

    def open(self,key,low,high,latest):
        pages,terminal,heads=self.open_heads(key)
        return Lookup(pages,terminal,hist.prove(heads,low,high,latest))


def verify(p,old,rows,proof):
    rows=p.order_rows(rows)
    require(all(0<=k<p.limit for k,_ in rows) and all(a[0]<b[0] for a,b in zip(rows,rows[1:])),
            "invalid source packet keys")
    if not rows:
        require(proof is None,"extraneous empty transition")
        return old
    def make(rank,lo,hi,children):
        return p.page(rank,len(children),p.empty_buffer,edge_tree(p,lo,hi,children).root())
    def apply(root,lo,hi,incoming,w,rank):
        if type(w) is LeafStep:
            require(rank in (None,0) and type(w.state) is bucket.State,"wrong terminal depth or state")
            empty=w.state==bucket.State(bucket.EMPTY_BASE,bucket.EMPTY_TAIL)
            require((EMPTY if empty else w.state.seal(p.bucket))==root,"unbound old terminal")
            if w.state.tail.size+len(incoming)<p.bucket.capacity:
                require(w.change is None,"premature compact")
                state=bucket.State(w.state.base,bucket.extend(p.bucket,w.state.tail,incoming))
                return [(lo,state.seal(p.bucket))]
            items=p.terminal_merge(w.state,incoming,w.change)
            require(all(lo<=k<hi for k,_ in items),"terminal split outside range")
            result=[]
            for g in groups(items,p.bucket.capacity):
                base,_=bucket.static(p.bucket,g)
                result.append((g[0][0] if result else lo,bucket.State(base,bucket.EMPTY_TAIL).seal(p.bucket)))
            return result
        require(type(w) is PageStep and (rank is None or w.rank==rank) and type(w.calls) is tuple,"wrong internal depth")
        take=p.generation_size(w.n)-p.buffer_count(w.local)
        if len(incoming)<take:
            require(not w.calls and digest(w.edges) and p.page(w.rank,w.n,w.local,w.edges)==root,"unbound idle child table")
            local=p.advance_buffer(w.local,incoming,w.change)
            return [(lo,p.page(w.rank,w.n,local,w.edges))]
        require(type(w.edges) is tuple and len(w.edges)==w.n,"incomplete old child table")
        require(p.page(w.rank,w.n,w.local,edge_tree(p,lo,hi,w.edges).root())==root,"unbound whole child table")
        forwarded=p.check_forward(w.local,incoming,take,w.change,w.n)
        calls=iter(w.calls)
        kids=[]
        for i,left,right,part in ranges(forwarded,w.edges,hi):
            if part:
                kids.extend(apply(w.edges[i][1],left,right,part,next(calls,None),w.rank-1))
            else:
                kids.append(w.edges[i])
        missing=object()
        require(next(calls,missing) is missing,"unused child transition")
        return pages(p,lo,hi,kids,w.rank,make)
    rank=0 if type(proof) is LeafStep else getattr(proof,"rank",None)
    result=apply(old,0,p.limit,rows,proof,rank)
    while len(result)>1:
        rank+=1
        result=pages(p,0,p.limit,result,rank,make)
    return result[0][1]


@dataclass(frozen=True,slots=True)
class Frame:
    rank:int
    n:int
    state:object
    local:object
    index:int
    low:int
    high:int
    path:tuple


@dataclass(frozen=True,slots=True)
class Lookup:
    pages:tuple
    terminal:object
    history:tuple


def read_heads(p,root,key,pages,terminal):
    require(type(pages) is tuple and 0<=key<p.limit,"invalid balanced key path")
    lo,hi=0,p.limit
    heads=[]
    for j,f in enumerate(pages):
        require(type(f) is Frame and f.rank==len(pages)-j and 2<=f.n<=p.arity and 0<=f.index<f.n
                and lo<=f.low<=key<f.high<=hi and (f.index!=0 or f.low==lo)
                and (f.index!=f.n-1 or f.high==hi),"inconsistent key-range witness")
        heads.append(p.lookup_buffer(f.state,key,f.local))
        lo,hi=f.low,f.high
    if terminal is None:
        require(not pages and root==EMPTY,"missing nonempty final node")
        child,selected=EMPTY,[]
    else:
        state,opening=terminal
        selected=list(p.terminal_lookup(state,key,opening))
        child=state.seal(p.bucket)
    for f,part in zip(reversed(pages),reversed(heads),strict=True):
        entry=p.edge(f.index,f.low,f.high,child)
        # Reconstruct the exact RFC parent from its canonical positional path.
        table=inclusion_root(f.n,f.index,entry,f.path)
        child=p.page(f.rank,f.n,f.state,table)
        selected.extend(part)
    require(child==root,"balanced directory does not close")
    return tuple(selected)


def read(p,root,key,low,high,latest,proof):
    require(type(proof) is Lookup,"invalid balanced lookup")
    return hist.read(read_heads(p,root,key,proof.pages,proof.terminal),low,high,latest,proof.history)
