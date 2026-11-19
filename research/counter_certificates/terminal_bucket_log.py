"""Raw-history routing with bounded terminal delta logs and a matched unbuffered binary upper tree."""

from dataclasses import dataclass
from hashlib import sha256
from math import isqrt
from struct import pack

import bitmap_merkle as bm
import checkpoint_buffer as cb
import checkpoint_routing as routed
import checkpoint_shared_cut as cut
import deferred_terminal as bucket
import nested_postings as hist
import nested_routing as eager
from packed_digit_runs import require
from vindex_history import digest


class Profile(routed.Profile):
    def __init__(self, width=256, bits=2, group=4, tags=40, *, direct=False, terminal_capacity=None, batch=False):
        super().__init__(width,1 if direct else bits,group,tags)
        self.direct, self.batch = direct,batch
        self.bucket = bucket.Layout(width, isqrt(width) if terminal_capacity is None else terminal_capacity)
        require(group <= self.bucket.capacity and (direct or self.cutoff == group),"unsupported outer terminal profile")
        self.domain = (b"TBUPPR02" if batch else b"TBUPPR01")+pack(">HHHHB",width,self.bits,group,self.bucket.capacity,int(direct))

    def seal(self,d):
        if not self.direct:
            return super().seal(d)
        require(type(d) is routed.Page and d.mask == 3 and d.local == cb.EMPTY and
                len(d.children) == 64 and self.prefix(d.start,d.level) == d.start,"invalid direct upper branch")
        bits = self.width-(self.depth-d.level)
        prefix = routed.packed(d.start >> (self.width-bits),bits)
        return sha256(self.domain+pack(">H",d.level)+prefix+d.children).digest()


class Table(cut.Table):
    def root(self,p):
        if not p.direct:
            if self.cached is None and self.allowed is None:
                self.tree = bm.from_slots(p.arity,{s:n.seal(p) for s,n in self.edges.items()})
                self.cached = bm.root(self.tree)
            return super().root(p)
        if self.cached is None:
            require(self.mask == 3,"incomplete direct child pair")
            hidden = iter(self.siblings)
            values = []
            for s in (0,1):
                if s in self.edges:
                    values.append(self.edges[s].seal(p))
                else:
                    h = next(hidden,None)
                    require(digest(h),"missing direct sibling")
                    values.append(h)
            end = object()
            require(next(hidden,end) is end,"unconsumed direct siblings")
            self.cached = b"".join(values)
        return self.cached


class Bucket:
    def __init__(self,epoch,state,store=None):
        self.epoch,self.state,self.store,self.cached = epoch,state,store,None

    def seal(self,p):
        if self.cached is None:
            self.cached = self.state.seal(p.bucket)
        return self.cached


@dataclass(frozen=True,slots=True)
class Proof:
    old: object
    compactions: tuple


@dataclass(slots=True)
class Span:
    first: int
    stop: int
    level: int | None
    children: tuple


def partition(p,entries):
    """Construct all compressed digit ranges by closing longest-common-prefix frames once."""
    require(entries,"empty split input")
    stack = []
    span = Span(0,1,None,())
    def finish(frame, last):
        level,parts = frame
        parts.append(last)
        return Span(parts[0].first,last.stop,level,tuple(parts))
    for i in range(1,len(entries)):
        a,b = entries[i-1][0],entries[i][0]
        require(a < b,"unordered split entries")
        level = p.depth-1-((a^b).bit_length()-1)//p.bits
        while stack and stack[-1][0] > level:
            span = finish(stack.pop(),span)
        if stack and stack[-1][0] == level:
            stack[-1][1].append(span)
        else:
            stack.append((level,[span]))
        span = Span(i,i+1,None,())
    while stack:
        span = finish(stack.pop(),span)
    return span


def sorted_merge(a,b):
    i = j = 0
    out = []
    while i < len(a) and j < len(b):
        if a[i][0] <= b[j][0]:
            out.append(a[i])
            i += 1
        else:
            out.append(b[j])
            j += 1
    out.extend(a[i:])
    out.extend(b[j:])
    return out


class Transaction(cut.Transaction):
    table_type = Table

    def small_bucket(self,entries):
        p, native = self.p,self.tips is not None
        if native:
            archive = bucket.Archive(p.bucket,entries)
            return Bucket(self.epoch,archive.state,archive)
        s,_ = bucket.static(p.bucket,entries)
        return Bucket(self.epoch,bucket.State(s,bucket.EMPTY_TAIL))

    def build(self,entries):
        p = self.p
        if len(entries) <= p.bucket.capacity:
            return self.small_bucket(entries)
        def materialize(node):
            if node.stop-node.first <= p.bucket.capacity:
                return self.small_bucket(entries[node.first:node.stop])
            level = node.level
            edges = {p.slot(entries[ch.first][0],level):materialize(ch) for ch in node.children}
            require(len(edges) == len(node.children) >= 2,"invalid static compressed split")
            return cut.Page(self.epoch,level,p.prefix(entries[node.first][0],level),(),Table(self.epoch,edges))
        return materialize(partition(p,entries))

    def bucket(self, old, rows, first, start):
        p,native = self.p,self.tips is not None
        before = old.state if old else bucket.State(bucket.EMPTY_BASE,bucket.EMPTY_TAIL)
        full = before.tail.size+len(rows) >= p.bucket.capacity
        if native:
            store = old.store if old else bucket.Archive(p.bucket)
            op = store.add(rows)
            if full:
                require(type(op) is bucket.Compact,"missing native bucket compaction")
                self.postings.append(op)
                return self.build(sorted(store.ends.items()))
            require(op is None,"unexpected native bucket compaction")
            return Bucket(self.epoch,store.state,store)
        if full:
            evidence = next(self.proofs,None)
            entries = bucket.merge(p.bucket,before,rows,evidence)
            require(all(p.prefix(k,first) == start for k,_ in entries),"compaction outside the terminal prefix")
            return self.build(entries)
        return Bucket(self.epoch,bucket.State(before.base,bucket.extend(p.bucket,before.tail,rows)))

    def rewrite(self, first, start, old, incoming):
        p = self.p
        if old is None or type(old) is Bucket:
            require(all(p.prefix(k,first) == start for k,_ in incoming),"terminal received wrong routed prefix")
            if old is not None and old.epoch < self.epoch:
                self.seen.add(old)
            return self.bucket(old,incoming,first,start)
        if not p.direct and not p.batch:
            return super().rewrite(first,start,old,incoming)
        if old.epoch < self.epoch:
            self.seen.add(old)
        shape = eager.Page(old.level,old.start,p.empty,0,bm.EMPTY)
        endpoints = (incoming[0],incoming[-1]) if p.batch else incoming
        level,base = p.place(first,start,shape,endpoints)
        if old.level == level:
            if old.epoch < self.epoch:
                self.active.add(old)
            table = old.table
            require(old.rows is not None,"opaque old batch residual")
            prior = old.rows
        else:
            table = Table(self.epoch,{p.slot(old.start,level):old})
            prior = ()
        if not p.direct:
            combined = sorted_merge(prior,incoming)
            if len(combined) < p.layout.capacity:
                for i in range(1,len(combined)):
                    k,a = combined[i-1]
                    j,b = combined[i]
                    require(k != j or cut.ref(a).last < cut.ref(b).first,"unordered partial batch")
                return cut.Page(self.epoch,level,base,tuple(combined),table)
            combine = hist.join if self.tips is None else hist.Node.branch
            incoming = bucket.grouped_in_order(combined,combine) if prior else incoming
        groups = eager.groups(p,level,incoming)
        chosen = sum(1 << s for s in groups)
        origin = table if table.epoch < self.epoch else self.origin.get(table)
        if origin is not None:
            require(origin.allowed is None or not chosen & ~origin.allowed,"unopened direct child")
            self.touched[origin] = self.touched.get(origin,0) | chosen
        edges = table.edges.copy()
        for s,part in groups.items():
            edges[s] = self.rewrite(level+1,p.prefix(part[0][0],level+1),edges.get(s),part)
        new = Table(self.epoch,edges,initial_mask=table.initial_mask,allowed=table.allowed,siblings=table.siblings)
        if origin is not None:
            self.origin[new] = origin
        if not p.direct and new.mask.bit_count() == 1:
            return edges[new.mask.bit_length()-1]
        return cut.Page(self.epoch,level,base,(),new)

    def apply(self,top,rows):
        if self.p.batch:
            combine = hist.join if self.tips is None else hist.Node.branch
            return self.rewrite(0,0,top,bucket.grouped(rows,combine))
        g = self.p.layout.capacity
        for i in range(0,len(rows),g):
            top = self.rewrite(0,0,top,rows[i:i+g])
        return top

    def opening(self,node):
        if type(node) is Bucket:
            require(node in self.seen,"unvisited original bucket")
            return node.state
        if node is None or not self.p.direct:
            return super().opening(node)
        require(node in self.seen,"unvisited original direct branch")
        d = node.descriptor(self.p)
        mask = self.touched.get(node.table,0)
        edges = d.children
        if mask:
            children = tuple(self.opening(node.table.edges[i]) for i in bm.iter_slots(mask))
            siblings = tuple(node.table.edges[i].seal(self.p) for i in (0,1) if not mask & (1 << i))
            edges = cut.EdgeCut(mask,children,siblings)
        return cut.OldPage(d.level,d.start,(),3,edges)


def load(p,old,first,start,declared):
    if old is None:
        return None
    if type(old) is bucket.State:
        node = Bucket(0,old)
        node.seal(p)
        return node
    require(type(old) is cut.OldPage and first <= old.level < p.depth and p.prefix(old.start,first) == start
            and p.prefix(old.start,old.level) == old.start and 0 <= old.bitmap < 1 << p.arity,
            "invalid bucket ancestor")
    if p.direct:
        require(old.bitmap == 3 and old.buffer == (),"invalid direct bucket ancestor")
    if type(old.edges) is cut.EdgeCut:
        hint = old.edges
        require(0 < hint.touched < 1 << p.arity and type(hint.children) is tuple and type(hint.siblings) is tuple
                and len(hint.children) == (hint.touched & old.bitmap).bit_count(),"invalid pruned bucket edge set")
        edges = {}
        for slot,child in zip(bm.iter_slots(hint.touched & old.bitmap),hint.children,strict=True):
            prefix = old.start | (slot << ((p.depth-old.level-1)*p.bits))
            edges[slot] = load(p,child,old.level+1,prefix,declared)
            require(edges[slot] is not None,"missing occupied child")
        table = Table(0,edges,initial_mask=old.bitmap,allowed=hint.touched,siblings=hint.siblings)
    else:
        require(type(old.edges) is bytes and len(old.edges) == (64 if p.direct else 32)
                and (old.bitmap or old.edges == bm.EMPTY),"invalid hidden bucket vector")
        table = Table(0,{},initial_mask=old.bitmap,allowed=0,opaque=old.edges)
    opaque = old.buffer if type(old.buffer) is cb.Literal else None
    rows = None if opaque is not None else old.buffer
    require((opaque is not None and opaque.size >= 2) or
            (type(rows) is tuple and len(rows) < p.layout.capacity),"invalid old routing residual")
    page = cut.Page(0,old.level,old.start,rows,table,opaque)
    declared.append(page)
    return page


def verify(p, root, rows, proof):
    require(type(proof) is Proof and type(proof.compactions) is tuple,"wrong bucket batch evidence")
    if not rows:
        require(proof == Proof(None,()),"unexpected empty bucket proof")
        return root
    declared = []
    top = load(p,proof.old,0,0,declared)
    require(cut.node_root(p,top) == root,"unbound original bucket root")
    tx = Transaction(p,1,proofs=proof.compactions)
    new = tx.apply(top,rows)
    end = object()
    require(next(tx.proofs,end) is end,"unused bucket compaction")
    for node in declared:
        require(node in tx.seen and node.table.allowed == tx.touched.get(node.table,0),"unused bucket edge")
        if node.local.size >= 2:
            require((node in tx.active) == (node.rows is not None),"unused literal disclosure")
    return cut.node_root(p,new)


@dataclass(frozen=True,slots=True)
class BucketVisit:
    state: bucket.State
    proof: bucket.Lookup


def read(p, root, key, low, high, latest, evidence):
    p.word(key)
    require(type(evidence) is eager.Evidence and type(evidence.path) is tuple
            and len(evidence.path) <= p.depth+1,"invalid bucket history path")
    parts, first = [], 0
    for v in evidence.path:
        require(root != eager.NIL,"unreachable bucket evidence")
        if type(v) is BucketVisit:
            require(v.state.seal(p.bucket) == root,"incorrect terminal header")
            parts.append(bucket.lookup(p.bucket,v.state,key,v.proof))
            root = eager.NIL
            continue
        require(type(v) is eager.Visit and p.seal(v.descriptor) == root,"incorrect spatial header")
        d,root = v.descriptor,eager.NIL
        if p.prefix(key,d.level) != d.start:
            require(v.lane is None and v.next_root is None and v.siblings == (),"irrelevant prefix opening")
            continue
        require(first <= d.level,"backtracking bucket path")
        first = d.level+1
        slot = p.slot(key,d.level)
        if p.direct:
            require(v.lane is None and v.siblings == () and v.next_root is None,"redundant direct evidence")
            root = d.children[32*slot:32*slot+32]
        else:
            parts.append(cb.lookup(p,d.local,key,v.lane))
            bm.verify_point(d.mask,d.children,slot,v.next_root,v.siblings)
            if v.next_root is not None:
                root = v.next_root
    require(root == eager.NIL,"unfinished bucket history path")
    return hist.read(tuple(v for seq in reversed(parts) for v in seq),low,high,latest,evidence.history)


class Archive:
    def __init__(self,p):
        self.p,self.epoch,self.top = p,0,None

    @property
    def root(self):
        return cut.node_root(self.p,self.top)

    def add(self,rows):
        if not rows:
            return Proof(None,())
        self.epoch += 1
        old = self.top
        tx = Transaction(self.p,self.epoch,{})
        self.top = tx.apply(old,rows)
        return Proof(tx.opening(old),tuple(tx.postings))

    def open(self,key,low,high,latest):
        p,node = self.p,self.top
        path,parts = [],[]
        while node is not None:
            if type(node) is Bucket:
                proof, roots = node.store.open(key)
                parts.append(roots)
                path.append(BucketVisit(node.state,proof))
                break
            d = node.descriptor(p)
            if p.prefix(key,d.level) != d.start:
                path.append(eager.Visit(d,None,None,()))
                break
            slot = p.slot(key,d.level)
            child = node.table.edges.get(slot)
            if p.direct:
                path.append(eager.Visit(d,None,None,()))
            else:
                local = tuple((k,n.ref) for k,n in node.rows) if d.local.size >= 2 and cb.possible(p,d.local,key) else None
                parts.append(tuple(n for k,n in node.rows if k == key))
                siblings = bm.prove(node.table.tree,1 << slot).siblings if child else ()
                path.append(eager.Visit(d,local,child.seal(p) if child else None,siblings))
            node = child
        return eager.Evidence(tuple(path),hist.prove([v for seq in reversed(parts) for v in seq],low,high,latest))
