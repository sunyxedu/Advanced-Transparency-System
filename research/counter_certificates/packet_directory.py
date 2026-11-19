"""Send full packets through a radix tree, checking the old directory once per visited page."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

import bitmap_merkle as bm
import packet_runs as runs
from balance_radix import Head
from ct_balance_log import Posting
from ct_semantic_index import bound_leaf, direct_opening
from hash_replay_batch import digest
from packed_digit_runs import require
from peak_endpoints import mask_bytes
from rfc_typed_belt import Stream, commitment, original_root, verify_increment
from vindex_history import verify_ordered_window, window


NO_TARGET = sha256(b"PDEMPTY0").digest()


def head_root(head):
    return NO_TARGET if head is None else sha256(b"PDHEAD01"+head.encode()).digest()


@dataclass(frozen=True, slots=True)
class Cell:
    queue: runs.Queue
    target: bytes
    ready: tuple = ()
    filters: tuple = ()

    def seal(self):
        require(type(self.queue) is runs.Queue and digest(self.target),"invalid packet cell")
        require(type(self.ready) is tuple and all(map(digest,self.ready)),"invalid frozen packet roots")
        if self.filters:
            from packet_filters import check
            check(self)
            return sha256(b"PDFCELL1"+self.queue.encode()+self.target+pack(">H",len(self.ready))+
                          b"".join(h+pack(">Q",m) for h,m in zip(self.ready,self.filters[:-1],strict=True))+
                          pack(">Q",self.filters[-1])).digest()
        if self.ready:
            return sha256(b"PDWAIT01"+self.queue.encode()+self.target+pack(">H",len(self.ready))+
                          b"".join(self.ready)).digest()
        return sha256(b"PDCELL01"+self.queue.encode()+self.target).digest()


EMPTY_CELL = Cell(runs.EMPTY,NO_TARGET)


@dataclass(frozen=True, slots=True)
class Header:
    bitmap: int
    table: bytes
    counts: int | None = None

    def root(self):
        if not self.bitmap:
            require(self.table == bm.EMPTY and self.counts in (None,0),"incorrect empty page")
            return NO_TARGET
        require(digest(self.table),"invalid sparse packet root")
        if self.counts is not None:
            return sha256(b"PDSLOTS1"+mask_bytes(self.bitmap)+mask_bytes(self.counts)+self.table).digest()
        return sha256(b"PDPAGE01"+mask_bytes(self.bitmap)+self.table).digest()


def page(entries, arity, limit, *, priority=False):
    """Build the contracted binary lookup tree with exactly s-1 joins for s occupied digits."""
    mask, previous, counts = 0,-1,0
    values = []
    for slot,cell in entries:
        require(type(slot) is int and previous < slot < arity and
                type(cell) is Cell and (cell.queue.size or cell.ready or cell.target!=NO_TARGET),"invalid active child")
        cell.queue.check(limit)
        mask |= 1 << slot
        if priority:
            from packet_priority import stride
            counts |= len(cell.ready) << (slot*stride(arity))
        values.append(cell.seal())
        previous = slot
    cursor = iter(values)
    def build(part):
        if part.bit_count() == 1:
            return bm.Node(part,next(cursor))
        below = (1 << bm.divider(part))-1
        return bm.fork(build(part&below),build(part&~below))
    tree = build(mask) if mask else None
    return Header(mask,bm.root(tree),counts if priority else None),tree


@dataclass(frozen=True, slots=True)
class Profile:
    width: int
    bits: int
    geometry: runs.Geometry
    greedy: bool = False
    block_root: bool = False
    splice: bool = False
    fuse: bool = False
    filters: object = None
    priority: bool = False
    chain: bool = False
    segments: bool = False

    def __post_init__(self):
        require(type(self.width) is int and 1 <= self.width <= 256 and type(self.bits) is int
                and 1 <= self.bits <= min(self.width,16) and type(self.geometry) is runs.Geometry
                and self.geometry == runs.Geometry.make(self.geometry.bases) and type(self.greedy) is bool
                and type(self.block_root) is bool and (not self.block_root or self.greedy),
                "invalid packet profile")
        require(type(self.splice) is bool and (not self.splice or self.block_root)
                and type(self.fuse) is bool and (not self.fuse or self.splice),"spliced packet profile")
        if self.filters is not None:
            from packet_filters import Filter
            require(self.fuse and type(self.filters) is Filter,"invalid filtered packet profile")
            self.filters.encode()
        require(type(self.priority) is bool and (not self.priority or self.fuse),"packed scheduler profile")
        require(type(self.chain) is bool and (not self.chain or
                self.priority and len(self.geometry.bases)==1),"fragment-chain profile")
        require(type(self.segments) is bool and (not self.segments or self.chain),"segmented posting profile")

    @property
    def depth(self):
        return (self.width+self.bits-1)//self.bits

    def arity(self, level):
        return 1 << (self.width - self.bits*(self.depth-1) if level == 0 else self.bits)

    def slot(self, key, level):
        require(type(key) is int and 0 <= key < 1 << self.width and 0 <= level < self.depth,
                "invalid routed packet key")
        return (key >> (self.bits*(self.depth-level-1))) & (self.arity(level)-1)

    def encode(self):
        return (pack(">HBB",self.width,self.bits,len(self.geometry.bases))+
                b"".join(pack(">Q",base) for base in self.geometry.bases))


@dataclass(frozen=True, slots=True)
class Terminal:
    old: Head | None
    increments: tuple


def updated_head(target, packet, proof):
    require(type(proof) is Terminal and (proof.old is None or type(proof.old) is Head)
            and head_root(proof.old) == target and type(proof.increments) is tuple and
            len(proof.increments)==len(packet),"unbound packet posting")
    count,last,root = 0,0,commitment(Stream.PAYLOAD,None)
    if proof.old is not None:
        count,last,root = proof.old.count,proof.old.last,proof.old.posting
    for v,inc in zip(packet,proof.increments,strict=True):
        require(v.key == packet[0].key and last <= v.position,"nonchronological posting packet")
        root = verify_increment(Stream.PAYLOAD,count,root,bound_leaf(v.position,v.value),inc)
        count,last = count+1,v.position+1
    return Head(last,count,root)


@dataclass(frozen=True, slots=True)
class Batch:
    old: tuple
    carries: tuple
    dispatches: tuple


@dataclass(frozen=True, slots=True)
class State:
    incoming: runs.Queue
    root: bytes

    def encode(self):
        require(digest(self.root),"invalid packet directory root")
        return self.incoming.encode()+self.root


GENESIS = State(runs.EMPTY,NO_TARGET)


def partition(profile, level, packet):
    require(0 < len(packet) <= profile.geometry.limit,"invalid page call length")
    if profile.fuse:
        slot=profile.slot(packet[0].key,level)
        if slot==profile.slot(packet[-1].key,level):
            return {slot:packet}
    fragments = {}
    for v in packet:
        fragments.setdefault(profile.slot(v.key,level),[]).append(v)
    return fragments


def process_page(profile, level, root, packet, proof, deliver):
    require(type(proof) is Batch and type(proof.old) is tuple and type(proof.carries) is tuple
            and type(proof.dispatches) is tuple, "invalid page transition")
    shape = profile.geometry
    arity = profile.arity(level)
    before,_ = page(proof.old,arity,shape.limit)
    require(before.root()==root and len(proof.carries)==shape.limit,"wrong start of page call")
    entries = dict(proof.old)
    carries,calls = iter(proof.carries),iter(proof.dispatches)
    position = 0
    for slot,rows in sorted(partition(profile,level,packet).items()):
        old = entries.get(slot,EMPTY_CELL)
        queue,target = old.queue,old.target
        for v in rows:
            queue,child = runs.append(shape,queue,v,next(carries))
            if child is not None:
                next_call = next(calls,None)
                require(type(next_call) is tuple and len(next_call)==2 and next_call[0]==position,
                        "missing or misplaced packet dispatch")
                call = next_call[1]
                target = deliver(slot,target,child,call)
            position += 1
        entries[slot] = Cell(queue,target)
    stop = object()
    require(next(calls,stop) is stop,"extra child invocation")
    after,_ = page(sorted(entries.items()),arity,shape.limit)
    return after.root()


def process(profile, level, root, packet, proof):
    def deliver(slot,target,child,call):
        if level+1 == profile.depth:
            return head_root(updated_head(target,child,call))
        return process(profile,level+1,target,child,call)
    if profile.priority:
        from packet_priority import process_page as scheduled
        return scheduled(profile,level,root,packet,proof,deliver)
    if profile.greedy:
        from packet_cups import process_page as scheduled
        return scheduled(profile,level,root,packet,proof,deliver)
    return process_page(profile,level,root,packet,proof,deliver)


@dataclass(frozen=True, slots=True)
class Write:
    carry: runs.Carry | None
    batch: Batch | None


def update(profile, state, row, proof):
    require(type(state) is State and type(row) is runs.Row and type(proof) is Write
            and 0 <= row.key < 1 << profile.width,"invalid source incidence")
    queue,packet = runs.append(profile.geometry,state.incoming,row,proof.carry)
    root = state.root
    if packet is not None:
        root = process(profile,0,root,packet,proof.batch)
    else:
        require(proof.batch is None,"unexpected root batch")
    return State(queue,root)


@dataclass(frozen=True, slots=True)
class Level:
    header: Header
    cell: Cell | None
    siblings: tuple
    pending: tuple


@dataclass(frozen=True, slots=True)
class Found:
    head: Head
    bridge: object
    opening: object
    digests: tuple


@dataclass(frozen=True, slots=True)
class Evidence:
    incoming: tuple
    levels: tuple
    finalized: Found | None


def finalized(size, key, low, high, latest, target, proof):
    require(type(proof) is Found and type(proof.head) is Head and proof.head.last <= size
            and head_root(proof.head) == target and type(proof.digests) is tuple,
            "unbound finalized posting")
    root = original_root(Stream.PAYLOAD,proof.head.count,proof.head.posting,proof.bridge)
    values = iter(proof.digests)
    found = []
    def leaf(p):
        h = next(values,None)
        require(digest(h),"missing finalized payload digest")
        if low <= p < high:
            found.append(runs.Row(key,p,h))
        return bound_leaf(p,h)
    positions = verify_ordered_window(root,0,size,low,high,latest,proof.opening,leaf)
    end = object()
    require(tuple(v.position for v in found)==positions and next(values,end) is end,
            "incorrect finalized rows")
    return tuple(found)


def lookup_page(profile,level,target,step,key,low,high,latest,filter_bit=None):
    require(target != NO_TARGET and type(step) is Level and type(step.header) is Header and
            type(step.header.bitmap) is int and 0 < step.header.bitmap < 1 << profile.arity(level)
            and step.header.root()==target,"unbound queried page")
    slot = profile.slot(key,level)
    require(step.cell is None or type(step.cell) is Cell,"invalid queried child")
    bm.verify_point(step.header.bitmap,step.header.table,slot,
                    None if step.cell is None else step.cell.seal(),step.siblings)
    cell = EMPTY_CELL if step.cell is None else step.cell
    if profile.priority:
        from packet_priority import count_at
        require(type(step.header.counts) is int and
                count_at(step.header.counts,slot,profile.arity(level))==len(cell.ready),
                "read inconsistent with packed packet count")
    if step.cell is None and profile.filters is not None:
        require(step.pending==(),"unexpected empty branch contents")
        return NO_TARGET,()
    if profile.greedy:
        from packet_cups import verify_pending
        return cell.target,verify_pending(profile,level,cell,key,low,high,latest,step.pending,filter_bit)
    require(not cell.ready,"frozen FIFO in immediate dispatch mode")
    return cell.target,runs.verify_query(profile.geometry,cell.queue,key,low,high,latest,step.pending)


def ordered_answer(chunks,latest):
    all_rows = tuple(v for chunk in reversed(chunks) for v in chunk)
    require(all(x.position<y.position for x,y in zip(all_rows,all_rows[1:])),"unordered query parts")
    return all_rows[-1:] if latest else all_rows


def read(profile,state,size,key,low,high,latest,evidence):
    window(0,size,low,high,latest)
    require(type(evidence) is Evidence and type(evidence.levels) is tuple and
            len(evidence.levels)<=profile.depth and 0 <= key < 1 << profile.width,"invalid packet query")
    chunks = [runs.verify_query(profile.geometry,state.incoming,key,low,high,latest,evidence.incoming)]
    target = state.root
    bit = profile.filters.bit(key) if profile.filters else None
    for l,step in enumerate(evidence.levels):
        target,rows = lookup_page(profile,l,target,step,key,low,high,latest,bit)
        chunks.append(rows)
    if target == NO_TARGET:
        require(evidence.finalized is None,"unexpected posting")
    else:
        require(len(evidence.levels)==profile.depth,"missing packet page")
        chunks.append(finalized(size,key,low,high,latest,target,evidence.finalized))
    return ordered_answer(chunks,latest)


class Page:
    def __init__(self):
        self.queues, self.targets = {},{}
        self.header,self.tree = Header(0,bm.EMPTY),None

    def snapshot(self):
        return tuple((i,Cell(self.queues[i].state,self.targets.get(i,NO_TARGET))) for i in sorted(self.queues))

    def receive(self, profile, level, packet, deliver):
        shape = profile.geometry
        old = self.snapshot()
        carries,dispatches = [],[]
        for slot,rows in sorted(partition(profile,level,packet).items()):
            if slot not in self.queues:
                self.queues[slot] = runs.Archive(shape)
            queue = self.queues[slot]
            for row in rows:
                witness,child = queue.add(row)
                carries.append(witness)
                if child is not None:
                    target,call = deliver(slot,child)
                    self.targets[slot] = target
                    dispatches.append((len(carries)-1,call))
        self.header,self.tree = page(self.snapshot(),profile.arity(level),shape.limit)
        return self.header.root(),Batch(old,tuple(carries),tuple(dispatches))

    def opening(self,slot,key,lo,hi,latest,filter_bit=None):
        target = self.targets.get(slot,NO_TARGET)
        if slot not in self.queues:
            return Level(self.header,None,(),()),target
        q = self.queues[slot]
        return (Level(self.header,Cell(q.state,target),bm.prove(self.tree,1 << slot).siblings,
                      q.open(key,lo,hi,latest)),target)


class Archive:
    def __init__(self, profile):
        self.profile = profile
        self.incoming = runs.Archive(profile.geometry)
        self.pages, self.postings, self.values = {},{},{}
        self.state = GENESIS

    def stash(self,row):
        address=(row.key,row.position) if self.profile.segments else row.position
        known=self.values.get(address)
        require(known is None or known==row.value,"two payload hashes at the same address")
        self.values[address]=row.value

    def value_at(self,key,pos):
        return self.values[key,pos] if self.profile.segments else self.values[pos]

    def finish(self,key,packet):
        store = self.postings.get(key)
        if store is None:
            store = self.postings[key] = Posting()
        positions = store.positions
        old = Head(positions[-1]+1,len(positions),store.belt.root) if positions else None
        increments = []
        for row in packet:
            require(row.key==key and (not positions or positions[-1]<row.position),"out-of-order delivery")
            positions.append(row.position)
            increments.append(store.belt.append_leaf(bound_leaf(row.position,row.value)))
        return head_root(Head(positions[-1]+1,len(positions),store.belt.root)),Terminal(old,tuple(increments))

    def receive(self, level, prefix, packet):
        at = (level,prefix)
        if at not in self.pages:
            if self.profile.greedy:
                from packet_cups import Page as ScheduledPage
                self.pages[at] = ScheduledPage(self.profile.filters)
                if self.profile.priority:
                    self.pages[at].header=Header(0,bm.EMPTY,0)
            else:
                self.pages[at] = Page()
        def deliver(slot,child):
            child_prefix = (prefix << self.profile.bits) | slot
            if level+1 == self.profile.depth:
                return self.finish(child_prefix,child)
            return self.receive(level+1,child_prefix,child)
        return self.pages[at].receive(self.profile,level,packet,deliver)

    def add(self,row):
        require(type(row) is runs.Row and 0 <= row.key < 1 << self.profile.width,"invalid native incidence")
        self.stash(row)
        carry,packet = self.incoming.add(row)
        root,call = self.state.root,None
        if packet is not None:
            root,call = self.receive(0,0,packet)
        self.state = State(self.incoming.state,root)
        return Write(carry,call)

    def open(self,key,lo,hi,latest):
        inc = self.incoming.open(key,lo,hi,latest)
        levels, prefix, target = [],0,self.state.root
        bit = self.profile.filters.bit(key) if self.profile.filters else None
        for l in range(self.profile.depth):
            if target == NO_TARGET:
                break
            node = self.pages[l,prefix]
            slot = self.profile.slot(key,l)
            opening,target = node.opening(slot,key,lo,hi,latest,bit)
            levels.append(opening)
            prefix = (prefix << self.profile.bits) | slot
        done = None
        if target != NO_TARGET:
            done = self.posting_window(key,lo,hi,latest)
        return Evidence(inc,tuple(levels),done)

    def posting_window(self,key,lo,hi,latest):
        store = self.postings[key]
        pos = store.positions
        opening,left,right = direct_opening(pos,store.tree.at(len(pos)).subroot,lo,hi,latest)
        return Found(Head(pos[-1]+1,len(pos),store.belt.root),store.belt.bridge(),opening,
                     tuple(self.value_at(key,p) for p in pos[left:right]))
