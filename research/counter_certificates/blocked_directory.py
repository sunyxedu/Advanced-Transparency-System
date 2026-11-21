"""Route canonical position-page histories through the main tree and opaque heads through transient subdirectories."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

import balanced_history as balanced
import blocked_postings as postings
import opaque_postings
import deferred_terminal as bucket
import nested_postings as history
from packed_digit_runs import require
import repeat_directory as repeat
import rfc_source_batch as rfc
from vindex_history import digest


@dataclass(frozen=True,slots=True)
class Handle:
    data:postings.List
    ref:history.Ref

    @classmethod
    def wrap(cls,cap,data):
        return cls(data,data.descriptor.ref(cap))


def binding(ref):
    return sha256(b"PBHEAD01"+ref.encode()).digest()


class Merges:
    def __init__(self,profile,proof=None):
        self.p=profile
        self.writing=proof is None
        self.data=[] if self.writing else iter(proof)

    def next(self):
        m=next(self.data,None)
        require(type(m) is postings.Merge and type(m.before) is tuple and len(m.before)==2,"missing original history merge")
        return m

    def combine(self,a,b):
        if self.writing:
            new,w=self.p.engine.combine(self.p.page_size,a.data,b.data,self.p.raw_hash)
            self.data.append(w)
            return Handle.wrap(self.p.page_size,new)
        return self.p.engine.verify_merge(self.p.page_size,a,b,self.next())

    def from_bound(self,old_hash,b):
        w=self.next()
        a=w.before[0].ref(self.p.page_size)
        require(binding(a)==old_hash,"wrong previous per-key list")
        return self.p.engine.verify_merge(self.p.page_size,a,b,w)

    def finish(self):
        if self.writing: return tuple(self.data)
        end=object()
        require(next(self.data,end) is end,"extra original history merges")


@dataclass(frozen=True,slots=True)
class Release:
    tape:repeat.Closing
    merges:tuple


@dataclass(frozen=True,slots=True)
class TerminalChange:
    base:tuple
    fragments:tuple
    merges:tuple


class Profile(repeat.BatchProfile):
    def __init__(self,page_size,raw_hash=None,*,width=256,bits=5,tags=7,terminal_capacity=8,shapes=True):
        child=repeat.BatchProfile(width,4,16,tags,terminal_capacity,balanced.Profile(width,2,4,40,terminal_capacity),
                                  degree_sized=True)
        super().__init__(width,bits,1<<bits,tags,terminal_capacity,child,degree_sized=True)
        require(type(page_size) is int and 2<=page_size<1<<31,"invalid posting page capacity")
        self.page_size,self.raw_hash=page_size,raw_hash
        self.engine=opaque_postings if shapes else postings
        self.domain=(b"PBDIR002" if shapes else b"PBDIR001")+sha256(self.domain+pack(">I",page_size)).digest()
        self.bucket.domain=(b"PBTERM02" if shapes else b"PBTERM01")+sha256(self.bucket.domain+pack(">I",page_size)).digest()

    def grouped(self,previous,incoming,merges):
        rows=bucket.sorted_merge(self.order_rows(previous),incoming)
        return bucket.grouped_in_order(rows,merges.combine)

    def forward(self,storage,rows,take):
        require(storage.state.size+take==storage.size,"wrong principal generation size")
        opening=repeat.Closing(tuple((k,v.ref) for k,v in storage.rows),storage.belt.bridge() if storage.rows else None)
        merges=Merges(self)
        result=self.grouped(storage.rows,rows,merges)
        return result,Release(opening,merges.finish())

    def check_forward(self,state,rows,take,change,degree):
        require(type(change) is Release and type(change.merges) is tuple,"missing principal release")
        self.check_tape(state,rows[:take],change.tape,degree)
        merges=Merges(self,change.merges)
        result=self.grouped(change.tape.rows,rows,merges)
        merges.finish()
        return result

    def terminal_store(self,entries):
        return Terminal(self,entries)

    def terminal_merge(self,state,incoming,w):
        require(type(w) is TerminalChange and type(w.base) is tuple and type(w.merges) is tuple,"missing terminal merge")
        base,_=bucket.static(self.bucket,w.base)
        require(base==state.base and state.tail.size+len(incoming)>=self.bucket.capacity,"wrong terminal compaction")
        old=bucket.pending(self.bucket,state.tail,w.fragments)
        merges=Merges(self,w.merges)
        updates=self.grouped(old,incoming,merges)
        result=[]
        for k,prior,new in bucket.aligned(w.base,updates):
            if new is not None:
                if prior is not None: new=merges.from_bound(prior,new)
                prior=binding(new)
            result.append((k,prior))
        merges.finish()
        return tuple(result)

    def terminal_lookup(self,state,key,proof):
        require(type(proof) is bucket.Lookup,"missing paged terminal lookup")
        old=bucket.base_value(self.bucket,state.base,key,proof.base)
        heads=[]
        if old is not None:
            require(type(proof.item) is history.Ref and binding(proof.item)==old,"invalid terminal posting root")
            heads.append(proof.item)
        else:
            require(proof.item is None,"spurious terminal match")
        if state.tail.mask & (1<<(key&63)):
            heads.extend(h for k,h in bucket.pending(self.bucket,state.tail,proof.fragments) if k==key)
        else: require(proof.fragments is None,"unused terminal queue")
        return tuple(heads)


class Terminal(bucket.Archive):
    def __init__(self,p,ends):
        self.profile,self.p=p,p.bucket
        self.ends=dict(ends)
        self.entries=tuple((k,binding(v.ref)) for k,v in sorted(self.ends.items()))
        base,self.tree=bucket.static(self.p,self.entries,True)
        self.state=bucket.State(base,bucket.EMPTY_TAIL)
        self.fragments=[]

    def add_packet(self,rows,*,ordered=False):
        require(ordered,"principal packets require unique sorted keys")
        refs=tuple((k,v.ref) for k,v in rows)
        if self.state.tail.size+len(rows)<self.p.capacity:
            self.state=bucket.State(self.state.base,bucket.extend(self.p,self.state.tail,refs))
            self.fragments.append(tuple(rows))
            return None,None
        fragments=tuple(tuple((k,v.ref) for k,v in seq) for seq in self.fragments)
        merges=Merges(self.profile)
        updates=self.profile.grouped([row for seq in self.fragments for row in seq],rows,merges)
        result=[]
        for key,old,new in bucket.aligned(self.entries,updates):
            if new is None: new=self.ends[key]
            elif old is not None: new=merges.combine(self.ends[key],new)
            result.append((key,new))
        return TerminalChange(self.entries,fragments,merges.finish()),result

    def open(self,key):
        proof,fragments,pending=self.lookup_fields(key)
        stored=self.ends.get(key)
        nodes=((stored,) if stored else ())+pending
        return bucket.Lookup(proof,stored.ref if stored else None,fragments),nodes


def receive(p,m,leaves,lists):
    require(len(leaves)==m.count and len(lists)==len(m.rows) and all(map(digest,leaves))
            and tuple(rfc.build_roots(leaves,rfc.phase(m.base,m.count)))==m.roots,"wrong source original leaf hashes")
    output=[]
    for (key,expected),indices in zip(m.rows,lists,strict=True):
        require(type(indices) is tuple and len(indices)==expected.count and all(type(i) is int and m.base<=i<m.base+m.count for i in indices),
                "wrong source occurrence ranks")
        rows=tuple((i,leaves[i-m.base]) for i in indices)
        output.append((key,Handle.wrap(p.page_size,p.engine.receive_source(p.page_size,expected,rows))))
    return output


@dataclass(frozen=True,slots=True)
class Range:
    pages:tuple
    terminal:object
    claimed:int|None
    mixed:tuple
    payload:tuple


def endpoint(node,low,high):
    while not isinstance(node,Handle):
        left,right=node.children
        node=right if right.ref.first<high else left
    return postings.last_position(node.data,low,high)


def mixed(roots,low,high,apply):
    stack=list(reversed(roots))
    while stack:
        n=stack.pop()
        ref=n if isinstance(n,history.Ref) else n.ref
        if not postings.overlap(ref,low,high): continue
        children=apply(n)
        if children: stack.extend(reversed(children))


class Archive(balanced.Archive):
    def open_window(self,key,low,high,latest,raw_record):
        pages,terminal,roots=self.open_heads(key)
        refs=[v.ref for v in roots]
        selected=history.selected(refs,low,high,latest)
        claimed=endpoint(roots[selected[-1]],low,high) if latest and selected else None
        first=low if claimed is None else claimed
        tape,values=[],[]
        def show(n):
            if isinstance(n,Handle):
                q,v=postings.open_range(self.p.page_size,n.data,first,high,False,self.p.raw_hash,raw_record)
                tape.append((q,len(v)))
                values.extend(v)
                return None
            l,r=n.children
            tape.append((l.ref,r.ref))
            return l,r
        mixed(roots,first,high,show)
        return Range(pages,terminal,claimed,tuple(tape),tuple(values))


def read_window(p,root,key,low,high,latest,query):
    require(type(query) is Range and type(latest) is bool and 0<=low<=high<1<<64 and type(query.payload) is tuple,
            "invalid paged historical question")
    roots=balanced.read_heads(p,root,key,query.pages,query.terminal)
    history.selected(roots,low,high,latest)
    claim=query.claimed
    require(claim is None or latest and type(claim) is int and low<=claim<high,"wrong latest original position")
    first=low if claim is None else claim
    ops=iter(query.mixed); at=0; result=[]
    def consume(ref):
        nonlocal at
        step=next(ops,None)
        require(type(step) is tuple and len(step)==2,"missing selected history head")
        l,r=step
        if type(l) is postings.Opening:
            require(l.claimed is None and type(r) is int and 0<=r<=len(query.payload)-at,"wrong original outputs")
            rows=postings.read_range(p.page_size,ref,first,high,False,l,query.payload[at:at+r])
            result.extend(rows);at+=r
            return None
        require(type(l) is history.Ref and type(r) is history.Ref and history.join(l,r)==ref,"wrong temporary history fork")
        return l,r
    mixed(roots,first,high,consume)
    sentinel=object()
    require(next(ops,sentinel) is sentinel and at==len(query.payload),"unused original or history witness")
    if latest:
        require((not result if claim is None else len(result)==1 and result[0][0]==claim),"incomplete newest original value")
    return tuple(result)
