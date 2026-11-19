"""Open an old spatial cut once, execute a whole raw batch, and seal the surviving directory once."""

from dataclasses import dataclass

import bitmap_merkle as bm
import checkpoint_buffer as cb
import checkpoint_routing as directory
import nested_postings as hist
import nested_routing as eager
import nested_terminal as terminal
from packed_digit_runs import require
from vindex_history import digest


def ref(value):
    return value.ref if type(value) is hist.Node else value


def assembled(mask, touched, values, siblings):
    rest = iter(siblings)
    def subtree(part):
        if not part & touched:
            h = next(rest, None)
            require(digest(h), "missing original vector boundary")
            return h
        if part.bit_count() == 1:
            return values.get(part.bit_length()-1)
        left = (1 << bm.divider(part))-1
        return bm.combine(subtree(part & left),subtree(part & ~left))
    require(touched != 0, "empty shared spatial cut")
    h = subtree(mask | touched)
    end = object()
    require(next(rest,end) is end, "unused original vector boundary")
    return bm.EMPTY if h is None else h


class Table:
    def __init__(self, epoch, edges, *, initial_mask=None, allowed=None, siblings=(), opaque=None):
        self.epoch, self.edges = epoch, edges
        self.initial_mask, self.allowed, self.siblings = initial_mask, allowed, siblings
        self.mask = (initial_mask or 0) | sum(1 << s for s in edges)
        self.cached, self.tree = opaque, None

    def root(self, p):
        if self.cached is None:
            hashes = {s: n.seal(p) for s,n in self.edges.items()}
            if self.allowed is None:
                self.tree = eager.vector(p,hashes.items())
                self.cached = bm.root(self.tree)
            else:
                self.cached = assembled(self.initial_mask,self.allowed,hashes,self.siblings)
        return self.cached


class Tip:
    def __init__(self, epoch, key, item, body=None):
        self.epoch, self.key, self.item, self.body = epoch, key, item, body
        self.cached = None

    def descriptor(self):
        return eager.Tip(self.key,self.item)

    def seal(self, p):
        if self.cached is None:
            self.cached = p.seal(self.descriptor())
        return self.cached


class Page:
    def __init__(self, epoch, level, start, rows, table, opaque=None):
        self.epoch, self.level, self.start = epoch, level, start
        self.rows, self.table, self.local, self.cached = rows, table, opaque, None

    def descriptor(self, p):
        if self.local is None:
            self.local = cb.literal(p,[(k,ref(v)) for k,v in self.rows])
        return directory.Page(self.level,self.start,self.local,self.table.mask,self.table.root(p))

    def seal(self, p):
        if self.cached is None:
            self.cached = p.seal(self.descriptor(p))
        return self.cached


@dataclass(frozen=True, slots=True)
class EdgeCut:
    touched: int
    children: tuple
    siblings: tuple


@dataclass(frozen=True, slots=True)
class OldPage:
    level: int
    start: int
    buffer: object
    bitmap: int
    edges: object


@dataclass(frozen=True, slots=True)
class Proof:
    old: object
    postings: tuple


def node_root(p, node):
    return eager.NIL if node is None else node.seal(p)


def load(p, old, first, prefix, declared):
    if old is None:
        return None
    if type(old) is eager.Tip:
        require(p.prefix(old.key,first) == prefix, "old tip outside edge")
        return Tip(0,old.key,old.head)
    require(type(old) is OldPage and first <= old.level < p.depth and p.prefix(old.start,first) == prefix
            and p.prefix(old.start,old.level) == old.start and 0 <= old.bitmap < 1 << p.arity,
            "invalid original shared page")
    if type(old.edges) is EdgeCut:
        c = old.edges
        require(0 < c.touched < 1 << p.arity and type(c.children) is tuple and type(c.siblings) is tuple
                and len(c.children) == (old.bitmap & c.touched).bit_count(), "invalid shared child set")
        edges = {}
        for s, child in zip(bm.iter_slots(old.bitmap & c.touched),c.children,strict=True):
            at = old.start | (s << ((p.depth-old.level-1)*p.bits))
            edges[s] = load(p,child,old.level+1,at,declared)
            require(edges[s] is not None,"empty occupied old child")
        table = Table(0,edges,initial_mask=old.bitmap,allowed=c.touched,siblings=c.siblings)
    else:
        require(digest(old.edges) and (old.bitmap or old.edges == bm.EMPTY), "bad unopened vector")
        table = Table(0,{},initial_mask=old.bitmap,allowed=0,opaque=old.edges)
    opaque = old.buffer if type(old.buffer) is cb.Literal else None
    rows = None if opaque is not None else old.buffer
    if opaque is not None:
        require(opaque.size >= 2,"unnecessary opaque short buffer")
    else:
        require(type(rows) is tuple and len(rows) < p.layout.capacity,"invalid old literal rows")
    node = Page(0,old.level,old.start,rows,table,opaque)
    declared.append(node)
    return node


class Transaction:
    table_type = Table

    def __init__(self, p, epoch, tips=None, proofs=()):
        self.p, self.epoch, self.tips = p, epoch, tips
        self.proofs = iter(proofs)
        self.postings = []
        self.seen, self.active, self.touched, self.origin = set(), set(), {}, {}

    def terminal(self, old, key, values):
        item = old.item if old else None
        body = None
        for value in values:
            if self.tips is None:
                proof = next(self.proofs, None)
                require(proof is not None,"missing terminal append")
                item = terminal.append(item,value,proof)
            else:
                if key not in self.tips:
                    self.tips[key] = terminal.Archive()
                end = self.tips[key]
                self.postings.append(end.add(value))
                item, body = end.top.item, end.top.history
        return Tip(self.epoch,key,item,body)

    def rewrite(self, first, start, old, incoming):
        p = self.p
        if old is not None and old.epoch < self.epoch:
            self.seen.add(old)
        if type(old) is Page:
            shape = eager.Page(old.level,old.start,p.empty,0,bm.EMPTY)
        else:
            shape = old.descriptor() if old else None
        level, base = p.place(first,start,shape,incoming)
        if level == p.depth:
            require(old is None or type(old) is Tip and old.key == base,"invalid old terminal")
            return self.terminal(old,base,[v for _,v in incoming])
        if type(old) is Page and old.level == level:
            if old.epoch < self.epoch:
                self.active.add(old)
            require(old.rows is not None,"attempted mutation of opaque old literal")
            rows, table = [*old.rows,*incoming], old.table
        else:
            edges = {}
            if old is not None:
                k = old.key if type(old) is Tip else old.start
                edges[p.slot(k,level)] = old
            rows, table = list(incoming), self.table_type(self.epoch,edges)
        capacity = p.layout.capacity
        if len(rows) >= capacity:
            # This direct grouping is for a whole-literal profile, where B <= G <= 2 log2 B.
            unique, groups = [], []
            combine = hist.join if self.tips is None else hist.Node.branch
            for key, value in rows[:capacity]:
                if key not in unique:
                    unique.append(key)
                    groups.append([])
                groups[unique.index(key)].append(value)
            heads = []
            for k, group in zip(unique,groups,strict=True):
                peaks = []
                for n,v in enumerate(group):
                    hist.carry(n,peaks,v,combine)
                heads.append((k,hist.fold(peaks,combine)))
            buckets = eager.groups(p,level,heads)
            touched = sum(1 << s for s in buckets)
            origin = table if table.epoch < self.epoch else self.origin.get(table)
            if origin is not None:
                require(origin.allowed is None or not touched & ~origin.allowed,"unopened old vector slot")
                self.touched[origin] = self.touched.get(origin,0) | touched
            edges = table.edges.copy()
            for s, group in buckets.items():
                edges[s] = self.rewrite(level+1,p.prefix(group[0][0],level+1),edges.get(s),group)
            table = self.table_type(self.epoch,edges,initial_mask=table.initial_mask,allowed=table.allowed,siblings=table.siblings)
            if origin is not None:
                self.origin[table] = origin
            rows = rows[capacity:]
            if not rows and table.mask.bit_count() == 1:
                return edges[table.mask.bit_length()-1]
        for i,(key,v) in enumerate(rows):
            ref(v).encode()
            previous = next((prior for k,prior in reversed(rows[:i]) if k == key),None)
            require(previous is None or ref(previous).last < ref(v).first,"unordered shared-cut history")
        return Page(self.epoch,level,base,tuple(rows),table)

    def apply(self, top, rows):
        require(self.p.cutoff == self.p.layout.capacity,"shared-cut verifier requires a whole-literal profile")
        for i in range(0,len(rows),self.p.layout.capacity):
            top = self.rewrite(0,0,top,rows[i:i+self.p.layout.capacity])
        return top

    def opening(self, node):
        if node is None:
            return None
        require(node in self.seen,"original node not visited")
        if type(node) is Tip:
            return node.descriptor()
        d = node.descriptor(self.p)
        body = (tuple((k,ref(v)) for k,v in node.rows)
                if node in self.active or len(node.rows) < 2 else d.local)
        table, touched = node.table,self.touched.get(node.table,0)
        edges = d.children
        if touched:
            siblings = bm.prove(table.tree,touched).siblings
            children = tuple(self.opening(table.edges[s]) for s in bm.iter_slots(table.mask & touched))
            edges = EdgeCut(touched,children,siblings)
        return OldPage(node.level,node.start,body,d.mask,edges)


def verify(p, root, rows, proof):
    require(type(proof) is Proof and type(proof.postings) is tuple, "wrong batch cut proof")
    if not rows:
        require(proof == Proof(None,()), "unexpected empty batch cut")
        return root
    declared = []
    old = load(p,proof.old,0,0,declared)
    require(node_root(p,old) == root,"shared old endpoint mismatch")
    tx = Transaction(p,1,proofs=proof.postings)
    new = tx.apply(old,rows)
    extra = object()
    require(next(tx.proofs,extra) is extra,"unconsumed terminal append")
    for page in declared:
        require(page in tx.seen and tx.touched.get(page.table,0) == page.table.allowed,
                "unused old page or child expansion")
        if (page.local.size if page.local is not None else len(page.rows)) >= 2:
            require((page in tx.active) == (page.rows is not None),"noncanonical old buffer opening")
    return node_root(p,new)


class Archive:
    def __init__(self,p):
        self.p, self.top, self.epoch, self.tips = p,None,0,{}

    @property
    def root(self):
        return node_root(self.p,self.top)

    def add(self,rows):
        if not rows:
            return Proof(None,())
        self.epoch += 1
        old = self.top
        tx = Transaction(self.p,self.epoch,self.tips)
        self.top = tx.apply(old,rows)
        return Proof(tx.opening(old),tuple(tx.postings))

    def open(self,key,low,high,latest):
        path,parts,node = [],[],self.top
        while node is not None:
            if type(node) is Tip:
                path.append(eager.Visit(node.descriptor(),None,None,()))
                if node.key == key:
                    parts.append((node.body,))
                break
            d = node.descriptor(self.p)
            if self.p.prefix(key,node.level) != node.start:
                path.append(eager.Visit(d,None,None,()))
                break
            opened = None
            if d.local.size >= 2 and cb.possible(self.p,d.local,key):
                opened = tuple((k,ref(v)) for k,v in node.rows)
            parts.append(tuple(v for k,v in node.rows if k == key))
            slot = self.p.slot(key,node.level)
            next_node = node.table.edges.get(slot)
            sibling = bm.prove(node.table.tree,1 << slot).siblings if next_node else ()
            path.append(eager.Visit(d,opened,next_node.seal(self.p) if next_node else None,sibling))
            node = next_node
        return eager.Evidence(tuple(path),hist.prove([v for seq in reversed(parts) for v in seq],low,high,latest))
