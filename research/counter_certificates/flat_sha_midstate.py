"""Compute ordinary SHA-256 from publisher-owned prefix states. Only full digests are exposed as node roots."""

from collections import OrderedDict
from hashlib import sha256
from struct import pack

import raw_sha_opening as native


def padded(data):
    if type(data) is not bytes or len(data)>=1<<61:
        raise ValueError("unsupported SHA-256 byte message")
    return data+b"\x80"+bytes((55-len(data))%64)+pack(">Q",8*len(data))


def blocks(length):
    if type(length) is not int or not 0<=length<1<<61:
        raise ValueError("invalid SHA-256 length")
    return (length+72)//64


def structural_cost(header,arity,first,child_bytes=32):
    if not 0<=first<arity or header<0 or child_bytes<1:
        raise ValueError("invalid flat-node address")
    return blocks(header+arity*child_bytes)-(header+first*child_bytes)//64


def common_blocks(old,new):
    """Equal complete padded blocks, including the rare case that an old padded message is a true prefix."""
    end=min(len(old),len(new))//64
    for i in range(end):
        if old[64*i:64*i+64]!=new[64*i:64*i+64]:
            return i
    return end


class Live:
    """Keep selected FIPS boundary states for one producer-side mutable flat node."""
    def __init__(self):
        self.previous=b""
        self.states={0:native.IV}
        self.root=None

    def update(self,message,keep=None):
        new=padded(message)
        n=len(new)//64
        target=set(range(1,n)) if keep is None else set(keep)
        if any(type(i) is not int or not 0<i<n for i in target):
            raise ValueError("expected proper padded-block cut")
        same=common_blocks(self.previous,new)
        available={i:h for i,h in self.states.items() if i<=same}
        # The old genuine terminal is a legal writer CV if its entire padded message became a prefix.
        old_n=len(self.previous)//64
        if self.root is not None and old_n<=same:
            available[old_n]=self.root
        kept={0:native.IV}
        start=0
        state=native.IV
        work=0
        for i in sorted(available.keys()|target|{n}):
            if i in available:
                state=available[i]
            else:
                state=native.segment(state,start,new[64*start:64*i],final=False)
                work+=i-start
            start=i
            if i in target:
                kept[i]=state
        self.states=kept
        self.root=state
        self.previous=new
        return state,work


class PrefixPool:
    """Share literal block prefixes across node identities; the complete-message hash table is a separate control."""
    def __init__(self,capacity=None):
        if capacity is not None and (type(capacity) is not int or capacity<0):
            raise ValueError("invalid prefix-state capacity")
        self.capacity=capacity
        self.prefixes=OrderedDict()
        self.resident=0
        self.peak_bytes=0
        self.peak_count=0
        self.misses=self.hits=self.compressions=0

    def digest(self,message):
        raw=padded(message)
        n=len(raw)//64
        state=native.IV
        start=0
        # A longest cached prefix suffices to resume this message. On fresh full blocks extend the cache.
        for i in range(n-1,0,-1):
            key=raw[:64*i]
            if key in self.prefixes:
                state=self.prefixes[key];self.prefixes.move_to_end(key)
                start=i;self.hits+=1
                break
        self.misses+=int(start==0)
        if self.capacity==0:
            self.compressions+=n
            return sha256(message).digest()
        for i in range(start+1,n):
            state=native.segment(state,i-1,raw[64*(i-1):64*i],final=False)
            key=raw[:64*i]
            self.prefixes[key]=state;self.resident+=len(key)+32
            if self.capacity is not None and len(self.prefixes)>self.capacity:
                removed,_=self.prefixes.popitem(last=False)
                self.resident-=len(removed)+32
        state=native.segment(state,n-1,raw[-64:],final=False)
        self.compressions+=n-start
        self.peak_count=max(self.peak_count,len(self.prefixes))
        self.peak_bytes=max(self.peak_bytes,self.resident)
        return state


class FlatSlots:
    """Materialize change addresses in one mutable node; fixed positions avoid scanning/copying the common prefix."""
    def __init__(self,header,slots):
        self.header=header
        self.order=tuple(slots)
        self.rank={k:i for i,k in enumerate(self.order)}
        self.values=dict(slots)
        if type(header) is not bytes or any(type(v) is not bytes or len(v)!=32 for v in self.values.values()):
            raise ValueError("invalid initial flat node")
        self.body=bytearray(padded(header+b"".join(self.values[k] for k in self.order)))
        self.states=[native.IV]+[None]*(len(self.body)//64)
        self.initial_blocks=self._continue(0)

    @property
    def root(self):
        return self.states[-1]

    def _continue(self,first):
        for i in range(first,len(self.states)-1):
            self.states[i+1]=native.segment(self.states[i],i,bytes(self.body[64*i:64*i+64]),final=False)
        return len(self.states)-1-first

    def patch(self,changes,*,header=None,order=None):
        if any(type(v) is not bytes or len(v)!=32 for v in changes.values()):
            raise ValueError("invalid changed child")
        if header is None and order is None:
            if any(k not in self.rank for k in changes):
                raise ValueError("new positions require their canonical occupancy header")
            first=len(self.body)
            for k,value in changes.items():
                prior=self.values[k]
                if prior==value:
                    continue
                at=len(self.header)+32*self.rank[k]
                first=min(first,at+next(i for i in range(32) if prior[i]!=value[i]))
                self.body[at:at+32]=value
                self.values[k]=value
            return self._continue(first//64)
        header=self.header if header is None else header
        order=self.order if order is None else tuple(order)
        ranks={k:i for i,k in enumerate(order)}
        if type(header) is not bytes or len(ranks)!=len(order) or not changes.keys()<=ranks.keys():
            raise ValueError("invalid new descriptor")
        values={k:(changes[k] if k in changes else self.values[k]) for k in order}
        body=bytearray(padded(header+b"".join(values[k] for k in order)))
        shared=common_blocks(self.body,body)
        self.states=self.states[:shared+1]+[None]*(len(body)//64-shared)
        self.body,self.header,self.order,self.rank,self.values=body,header,order,ranks,values
        return self._continue(shared)


def native_header(rule,layout):
    # Exactly Test.digest / Layout.fork / single_posting_merkle.fork_hash in the existing four-slot root.
    if rule.kind==0:
        if layout.prefix==0:
            return b"BMFORK01"+bytes([rule.bit])
        return b"BPfork01"+pack(">HH",layout.prefix,rule.bit)
    if rule.kind==1:
        return b"QFdigit1"+pack(">HHB",layout.prefix,rule.bit,sum(rule.masks))
    if rule.kind==2:
        return b"QFslots1"+pack(">HHHHB",layout.prefix,rule.bit,rule.left+1,rule.right+1,rule.arity)+bytes(rule.masks)
    raise ValueError("unknown registered four-slot selector")


def context(header,count):
    return sha256(b"SFctx001"+pack(">IQ",len(header),count)+header).digest()


EMPTY=sha256(b"SFseed01").digest()


def roll_step(i,previous,child,ctx=None):
    if type(i) is not int or not 0<=i<1<<64 or len(previous)!=32 or len(child)!=32 or ctx is not None and len(ctx)!=32:
        raise ValueError("invalid rolled child")
    domain=b"SFstep01" if ctx is None else b"SFlast01"+ctx
    return sha256(domain+pack(">Q",i)+previous+child).digest()


def rolled(header,children):
    if not children:
        raise ValueError("empty node must use its distinct empty root")
    ctx=context(header,len(children))
    trail=[EMPTY]
    for i,child in enumerate(children):
        trail.append(roll_step(i,trail[-1],child,ctx if i==len(children)-1 else None))
    return trail


def rolled_open(trail,children,requested):
    indices=sorted(requested)
    chosen=set(indices)
    if len(trail)!=len(children)+1 or not indices or indices[0]<0 or indices[-1]>=len(children) or len(chosen)!=len(indices):
        raise ValueError("invalid opened children")
    k=indices[0]
    return ([trail[k]] if k else [])+[v for i,v in enumerate(children[k:],k) if i not in chosen]


def verify_rolled(header,count,expected,known,witness):
    """Only full domain-separated SHA hashes occur here; the writer's compression states are never proof objects."""
    if not known or type(count) is not int or not 0<count<1<<64 or any(type(k) is not int or not 0<=k<count for k in known):
        raise ValueError("invalid requested source positions")
    start=min(known)
    if len(witness)!=int(bool(start))+count-start-len(known) or any(type(v) is not bytes or len(v)!=32 for v in witness):
        raise ValueError("wrong rolled proof length")
    terms=iter(witness);value=next(terms) if start else EMPTY;ctx=context(header,count)
    for i in range(start,count):
        child=known[i] if i in known else next(terms)
        value=roll_step(i,value,child,ctx if i==count-1 else None)
    if value!=expected:
        raise ValueError("different rolling root, descriptor, or child")
    return 2*(count-start)


def verify_rolled_header(header,count,expected,trailer):
    """Bind a public descriptor (e.g. an occupancy mask) through the last ordinary hash link."""
    if type(count) is not int or count<1 or len(trailer)!=(2 if count>1 else 1):
        raise ValueError("wrong public rolling trailer")
    child=trailer[-1]
    if type(child) is not bytes or len(child)!=32:
        raise ValueError("wrong terminal child")
    return verify_rolled(header,count,expected,{count-1:child},trailer[:-1])
