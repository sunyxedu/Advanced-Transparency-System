"""Accumulate true historical segments in one terminal bucket before updating its immutable key table."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from checkpoint_buffer import compact_ref
from ct_cold_disclosure import TreeHash, visit
import nested_postings as hist
import nested_terminal as terminal
from packed_digit_runs import require
from rank_page_cover import Directory
from vindex_history import digest


BASE_NIL = sha256(b"TBEMPTY1").digest()
TAIL_NIL = sha256(b"TBEMPTY2").digest()


def head_hash(item):
    return sha256(b"NPBHEAD1"+item.encode()).digest()


class Layout:
    def __init__(self, width, capacity, chunk=4):
        require(4 <= capacity <= width < 1 << 16 and 1 <= chunk <= capacity,
                "invalid terminal bucket profile")
        self.width, self.capacity, self.chunk = width, capacity, chunk
        self.tag_bits = min(8, width//capacity)
        self.tag_mask = (1 << self.tag_bits)-1
        self.domain = b"TBROOT01"+pack(">HHH",width,capacity,chunk)

    def key(self,k):
        require(type(k) is int and 0 <= k < 1 << self.width,"invalid terminal route")
        return k.to_bytes((self.width+7)//8,"big")


@dataclass(frozen=True, slots=True)
class Base:
    size: int
    tags: int
    root: bytes


@dataclass(frozen=True, slots=True)
class Tail:
    size: int
    mask: int
    root: bytes


EMPTY_BASE, EMPTY_TAIL = Base(0,0,BASE_NIL), Tail(0,0,TAIL_NIL)


@dataclass(frozen=True, slots=True)
class State:
    base: Base
    tail: Tail

    def seal(self,p):
        b,t = self.base,self.tail
        require(0 <= b.size <= p.capacity and 0 <= t.size < p.capacity and b.size+t.size > 0,
                "invalid occupied terminal")
        body = bytearray(p.domain+pack(">II",b.size,t.size))
        if b.size:
            require(0 <= b.tags < 1 << (p.tag_bits*b.size) and digest(b.root),"invalid static table")
            body.extend(b.tags.to_bytes((b.size*p.tag_bits+7)//8,"big")+b.root)
        else:
            require(b == EMPTY_BASE,"bad empty table")
        if t.size:
            require(0 < t.mask < 1 << 64 and digest(t.root),"invalid terminal queue")
            body.extend(pack(">Q",t.mask)+t.root)
        else:
            require(t == EMPTY_TAIL,"bad empty terminal queue")
        return sha256(bytes(body)).digest()


def block(p, entries):
    require(0 < len(entries) <= p.chunk,"bad static block")
    body = bytearray(b"TBCHNK01"+pack(">I",len(entries)))
    for k,h in entries:
        require(digest(h),"invalid terminal value commitment")
        body.extend(p.key(k)+h)
    return sha256(bytes(body)).digest()


def static(p, entries, retain=False):
    require(len(entries) <= p.capacity and all(a[0] < b[0] for a,b in zip(entries,entries[1:])),
            "unsorted static bucket")
    tree = Directory(TreeHash,retain)
    tags = 0
    for i,(k,_) in enumerate(entries):
        tags |= (k & p.tag_mask) << (p.tag_bits*i)
    for i in range(0,len(entries),p.chunk):
        tree.append_leaf(block(p,entries[i:i+p.chunk]))
    return (Base(len(entries),tags,tree.root()) if entries else EMPTY_BASE),tree


def extend(p, previous, rows):
    require(rows,"empty pending fragment")
    body = bytearray(b"TBDELTA1"+previous.root+pack(">I",len(rows)))
    mask = previous.mask
    for key,h in rows:
        body.extend(p.key(key)+compact_ref(h))
        mask |= 1 << (key & 63)
    return Tail(previous.size+len(rows),mask,sha256(bytes(body)).digest())


def pending(p, state, fragments):
    require(type(fragments) is tuple and len(fragments) <= state.size,"bad terminal fragment list")
    at, rows = EMPTY_TAIL, []
    for part in fragments:
        require(type(part) is tuple and 0 < len(part) <= state.size-at.size,"bad terminal fragment extent")
        at = extend(p,at,part)
        rows.extend(part)
    require(at == state,"terminal pending root mismatch")
    return rows


@dataclass(frozen=True, slots=True)
class Compact:
    base: tuple
    fragments: tuple
    appends: tuple


def grouped(rows, combine):
    return grouped_in_order(sorted(rows,key=lambda pair:pair[0]),combine)


def sorted_merge(a,b):
    i=j=0
    out=[]
    while i<len(a) and j<len(b):
        if a[i][0]<=b[j][0]:
            out.append(a[i])
            i+=1
        else:
            out.append(b[j])
            j+=1
    out.extend(a[i:])
    out.extend(b[j:])
    return out


def merge_inputs(old,rows,combine,ordered):
    if ordered:
        require(all(a[0]<b[0] for a,b in zip(rows,rows[1:])),"unsorted incoming terminal batch")
        return grouped_in_order(sorted_merge(sorted(old,key=lambda pair:pair[0]),rows),combine)
    return grouped([*old,*rows],combine)


def aligned(base,changes):
    """Merge a static table and unique updates in order, retaining each value's origin."""
    i=0
    for key,new in changes:
        while i<len(base) and base[i][0]<key:
            yield base[i][0],base[i][1],None
            i+=1
        old=None
        if i<len(base) and base[i][0]==key:
            old=base[i][1]
            i+=1
        yield key,old,new
    for j in range(i,len(base)):
        yield base[j][0],base[j][1],None


def grouped_in_order(rows, combine):
    result = []
    for k, v in rows:
        if not result or result[-1][0] != k:
            result.append([k,0,[]])
        seq = result[-1]
        hist.carry(seq[1],seq[2],v,combine)
        seq[1] += 1
    return [(k,hist.fold(peaks,combine)) for k,_,peaks in result]


def merge(p, state, rows, proof, *, ordered=False):
    require(type(proof) is Compact and type(proof.base) is tuple and type(proof.appends) is tuple
            and state.tail.size+len(rows) >= p.capacity,"premature terminal compaction")
    base,_ = static(p,proof.base)
    require(base == state.base,"wrong old complete terminal table")
    earlier = pending(p,state.tail,proof.fragments)
    changes = iter(proof.appends)
    result=[]
    for k,old,h in aligned(proof.base,merge_inputs(earlier,rows,hist.join,ordered)):
        if h is None:
            result.append((k,old))
            continue
        if old is not None:
            op = next(changes,None)
            prior,new = terminal.advance(h,op)
            require(prior is not None and head_hash(prior) == old,"unbound prior per-key history")
        else:
            new = terminal.one(h)
        result.append((k,head_hash(new)))
    end = object()
    require(next(changes,end) is end,"unconsumed terminal changes")
    return tuple(result)


def candidate_blocks(p,base,key):
    return sorted({i//p.chunk for i in range(base.size)
                   if (base.tags >> (i*p.tag_bits)) & p.tag_mask == key & p.tag_mask})


@dataclass(frozen=True, slots=True)
class Blocks:
    rows: tuple
    siblings: tuple


def base_value(p,base,key,proof):
    ranks = candidate_blocks(p,base,key)
    if not ranks:
        require(proof is None,"unnecessary static opening")
        return None
    require(type(proof) is Blocks and type(proof.rows) is tuple and len(proof.rows) == len(ranks)
            and type(proof.siblings) is tuple,"wrong static candidate blocks")
    hidden, opened, found = iter(proof.siblings), iter(proof.rows), []
    def outside(_s,_n):
        h = next(hidden,None)
        require(digest(h),"missing static sibling")
        return h
    def inside(i):
        entries = next(opened,None)
        require(type(entries) is tuple and len(entries) == min(p.chunk,base.size-i*p.chunk),"wrong static block length")
        found.extend(h for k,h in entries if k == key)
        return block(p,entries)
    n = (base.size+p.chunk-1)//p.chunk
    root = visit(n,[(i,i+1) for i in ranks],outside,inside,TreeHash.join)
    end = object()
    require(root == base.root and next(hidden,end) is end and len(found) <= 1,"wrong static opening")
    return found[0] if found else None


@dataclass(frozen=True, slots=True)
class Lookup:
    base: Blocks | None
    item: terminal.Item | None
    fragments: tuple | None


def lookup(p,state,key,proof):
    require(type(proof) is Lookup,"missing terminal lookup")
    expected = base_value(p,state.base,key,proof.base)
    heads = []
    if expected is None:
        require(proof.item is None,"unexpected static key history")
    else:
        require(type(proof.item) is terminal.Item and head_hash(proof.item) == expected,"wrong static key history")
        heads.append(proof.item.ref)
    if state.tail.mask & (1 << (key & 63)):
        heads.extend(h for k,h in pending(p,state.tail,proof.fragments) if k == key)
    else:
        require(proof.fragments is None,"unnecessary pending terminal opening")
    return tuple(heads)


class Archive:
    def __init__(self,p,ends=()):
        self.p = p
        self.ends = dict(ends)
        self.entries = tuple((k,head_hash(self.ends[k].top.item)) for k in sorted(self.ends))
        base,self.tree = static(p,self.entries,True)
        self.state = State(base,EMPTY_TAIL)
        self.fragments = []

    def add(self, rows, *, ordered=False):
        return self.add_packet(rows,ordered=ordered)[0]

    def add_packet(self,rows,*,ordered=False):
        refs = tuple((k,n.ref) for k,n in rows)
        if self.state.tail.size+len(rows) < self.p.capacity:
            self.state = State(self.state.base,extend(self.p,self.state.tail,refs))
            self.fragments.append(tuple(rows))
            return None,None
        before = tuple(tuple((k,v.ref) for k,v in part) for part in self.fragments)
        changes = []
        updated=merge_inputs([v for part in self.fragments for v in part],rows,hist.Node.branch,ordered)
        entries=[]
        for k,old,node in aligned(self.entries,updated):
            if node is not None:
                if old is not None:
                    changes.append(self.ends[k].add(node))
                else:
                    self.ends[k]=terminal.Archive()
                    self.ends[k].add(node)
            entries.append((k,self.ends[k]))
        return Compact(self.entries,before,tuple(changes)),entries

    def lookup_fields(self,key):
        ranks = candidate_blocks(self.p,self.state.base,key)
        witness = None
        if ranks:
            cut = self.tree.at(self.tree.count)
            aside = []
            visit(cut.n,[(i,i+1) for i in ranks],lambda s,n:aside.append(cut.subroot(s,n)),
                  lambda _:None,lambda *_:None)
            witness = Blocks(tuple(self.entries[i*self.p.chunk:(i+1)*self.p.chunk] for i in ranks),tuple(aside))
        fragments = None
        if self.state.tail.mask & (1 << (key & 63)):
            fragments = tuple(tuple((k,n.ref) for k,n in part) for part in self.fragments)
        nodes=tuple(n for part in self.fragments for k,n in part if k==key)
        return witness,fragments,nodes

    def open(self,key):
        witness,fragments,nodes=self.lookup_fields(key)
        tip=self.ends[key].top if key in self.ends else None
        nodes=((tip.history,) if tip else ())+nodes
        return Lookup(witness,tip.item if tip else None,fragments),tuple(nodes)
