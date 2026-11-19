"""Authenticated spatial batches that omit intermediate buffers consumed before publication."""

from dataclasses import dataclass
from hashlib import sha256
from secrets import SystemRandom
from struct import pack

import bitmap_merkle as bm
import checkpoint_buffer as buffer
import nested_postings as hist
import nested_routing as eager
import nested_terminal as terminal
from packed_digit_runs import require
from vindex_history import digest


def packed(value, bits):
    require(type(value) is int and 0 <= value < 1 << bits, "noncanonical packed directory field")
    return value.to_bytes((bits+7)//8, "big")


@dataclass(frozen=True, slots=True)
class Page:
    level: int
    start: int
    local: object
    mask: int
    children: bytes


class Profile(eager.Profile):
    def __init__(self, width, bits, capacity, tags):
        super().__init__(width, bits, capacity, tags)
        self.cutoff = min(capacity, 2*bits)
        self.literal_bits = min(8, tags)
        self.domain = b"CPROUT01"+pack(">HHHH", width, bits, capacity, tags)

    def local_bytes(self, v):
        if type(v) is buffer.Literal:
            n = v.size
            require(0 <= n <= self.cutoff and n < self.layout.capacity, "bad literal size")
            head = pack(">H", n)
            if n == 0:
                require(v == buffer.EMPTY, "incorrect empty literal")
                return head
            if n == 1:
                require(type(v.body) is tuple and len(v.body) == 2 and v.tags == 0, "bad inline literal")
                return head+self.word(v.body[0])+buffer.compact_ref(v.body[1])
            require(digest(v.body), "bad literal digest")
            return head+packed(v.tags, n*self.literal_bits)+v.body
        h = v.header
        require(self.cutoff < h.count < self.layout.capacity and 0 < h.lanes <= h.count
                and v.mode in (0, 1, 2) and digest(h.tape), "bad promoted table")
        head = pack(">HHB", h.count, h.lanes, v.mode)
        head += bytes([v.salt != 1])
        head += self.word(v.salt) if v.salt != 1 else b""
        if v.mode == 2:
            head += packed(v.order, h.lanes*self.layout.rank_bits)
        else:
            require(v.order == 0, "unexpected ordered ranks")
        return head+packed(h.tags, h.lanes*(self.layout.bits+1))+packed(h.ranks, h.lanes*self.layout.rank_bits)+h.tape

    def seal(self, desc):
        if type(desc) is not Page:
            return super().seal(desc)
        require(0 <= desc.level < self.depth and self.prefix(desc.start, desc.level) == desc.start
                and 0 <= desc.mask < 1 << self.arity and digest(desc.children)
                and (desc.mask != 0 or desc.children == bm.EMPTY), "invalid checkpoint branch")
        shift = (self.depth-desc.level)*self.bits
        prefix = packed(desc.start >> shift, max(0, self.width-shift))
        body = bytes([desc.level])+prefix+packed(desc.mask, self.arity)
        if desc.mask:
            body += desc.children
        return sha256(self.domain+b"P"+body+self.local_bytes(desc.local)).digest()

    def place_at(self, first, start, old, rows):
        shape = eager.Page(old.level, old.start, self.empty, 0, bm.EMPTY) if type(old) is Page else old
        return self.place(first, start, shape, rows)


@dataclass(frozen=True, slots=True)
class Release:
    buffer: buffer.Closing
    cut: bm.Cut
    children: tuple


@dataclass(frozen=True, slots=True)
class Call:
    old: object
    full: Release | None
    tail: object


def verify(p, first, start, prior, rows, op):
    require(type(op) is Call and 0 < len(rows) <= p.layout.capacity and p.seal(op.old) == prior,
            "unbound batch endpoint")
    old = op.old
    level, base = p.place_at(first, start, old, rows)
    if level == p.depth:
        require(op.full is None and type(op.tail) is tuple and len(op.tail) == len(rows)
                and (old is None or type(old) is eager.Tip and old.key == base), "bad terminal batch")
        head = old.head if old else None
        for (_, child), step in zip(rows, op.tail, strict=True):
            head = terminal.append(head, child, step)
        return eager.Tip(base, head)
    if type(old) is Page and old.level == level:
        state, mask, root = old.local, old.mask, old.children
    else:
        state = buffer.EMPTY
        point = None if old is None else (old.key if type(old) is eager.Tip else old.start)
        mask, root = (0, bm.EMPTY) if old is None else (1 << p.slot(point, level), prior)
    take = p.layout.capacity-buffer.count(state)
    only = None
    if take <= len(rows):
        require(type(op.full) is Release and type(op.full.children) is tuple, "missing batch release")
        released = buffer.close(p, state, rows[:take], op.full.buffer)
        buckets = eager.groups(p, level, released)
        require(len(op.full.children) == len(buckets), "unmatched child transitions")
        touched = sum(1 << s for s in buckets)
        before = bm.old_values(mask, touched, op.full.cut)
        after = {}
        for (s, part), child in zip(buckets.items(), op.full.children, strict=True):
            only = verify(p, level+1, p.prefix(part[0][0], level+1), before.get(s, eager.NIL), part, child)
            after[s] = p.seal(only)
        previous, next_root = bm.roots(mask, touched, before, after, op.full.cut.siblings)
        require(previous == root, "unbound released child vector")
        mask, root, state, rows = mask | touched, next_root, buffer.EMPTY, rows[take:]
    else:
        require(op.full is None, "unexpected batch release")
    state = buffer.advance(p, state, rows, op.tail)
    if only is not None and not buffer.count(state) and mask.bit_count() == 1:
        return only
    return Page(level, base, state, mask, root)


def read(p, root, key, low, high, latest, proof):
    p.word(key)
    require(type(proof) is eager.Evidence and type(proof.path) is tuple and len(proof.path) <= p.depth+1,
            "invalid endpoint path")
    parts, first = [], 0
    for step in proof.path:
        require(type(step) is eager.Visit and step.descriptor is not None and root != eager.NIL
                and p.seal(step.descriptor) == root, "wrong endpoint page")
        d = step.descriptor
        root = eager.NIL
        if type(d) is Page and p.prefix(key, d.level) == d.start:
            require(first <= d.level, "backtracking endpoint path")
            first = d.level+1
            parts.append(buffer.lookup(p, d.local, key, step.lane))
            s = p.slot(key, d.level)
            bm.verify_point(d.mask, d.children, s, step.next_root, step.siblings)
            if step.next_root is not None:
                require(step.next_root != eager.NIL, "empty occupied child")
                root = step.next_root
        else:
            require(step.lane is None and step.next_root is None and step.siblings == (), "unused endpoint opening")
            if type(d) is eager.Tip and d.key == key:
                parts.append((d.head.ref,))
    require(root == eager.NIL, "incomplete endpoint path")
    return hist.read(tuple(v for part in reversed(parts) for v in part), low, high, latest, proof.history)


class Site:
    def __init__(self, p, rng, edges):
        self.active = buffer.Archive(p, rng)
        self.edges, self.tree = edges, None
        if edges:
            s, old = next(iter(edges.items()))
            self.tree = bm.Node(1 << s, p.seal(old))


class Archive:
    def __init__(self, p, rng=None):
        self.p, self.rng = p, SystemRandom() if rng is None else rng
        self.top, self.pages, self.tips = None, {}, {}

    @property
    def root(self):
        return self.p.seal(self.top)

    def add(self, rows):
        require(0 < len(rows) <= self.p.layout.capacity, "invalid source chunk")
        self.top, op = self.rewrite(0, 0, self.top, rows)
        return op

    def rewrite(self, first, start, old, rows):
        p = self.p
        level, base = p.place_at(first, start, old, rows)
        if level == p.depth:
            if base not in self.tips:
                self.tips[base] = terminal.Archive()
            tip = self.tips[base]
            steps = tuple(tip.add(n) for _, n in rows)
            return eager.Tip(base, tip.top.item), Call(old, None, steps)
        loc = level, base
        if type(old) is not Page or old.level != level:
            edges = {}
            if old is not None:
                k = old.key if type(old) is eager.Tip else old.start
                edges[p.slot(k, level)] = old
            require(loc not in self.pages, "duplicate endpoint page")
            self.pages[loc] = Site(p, self.rng, edges)
        site = self.pages[loc]
        take = p.layout.capacity-buffer.count(site.active.state)
        full = None
        if take <= len(rows):
            closed, opening = site.active.discharge(rows[:take])
            buckets = eager.groups(p, level, closed)
            touched = sum(1 << s for s in buckets)
            cut = bm.prove(site.tree, touched)
            ops = []
            for s, part in buckets.items():
                sub, op = self.rewrite(level+1, p.prefix(part[0][0], level+1), site.edges.get(s), part)
                site.edges[s] = sub
                ops.append(op)
            site.tree = eager.vector(p, ((s, p.seal(d)) for s, d in site.edges.items()))
            full = Release(opening, cut, tuple(ops))
            site.active = buffer.Archive(p, self.rng)
            rows = rows[take:]
        tail = site.active.advance(rows)
        if full is not None and not buffer.count(site.active.state) and len(site.edges) == 1:
            new = next(iter(site.edges.values()))
            del self.pages[loc]
        else:
            new = Page(level, base, site.active.state, bm.mask_of(site.tree), bm.root(site.tree))
        return new, Call(old, full, tail)

    def open(self, key, low, high, latest):
        p, desc = self.p, self.top
        path, parts = [], []
        while desc is not None:
            if type(desc) is Page and p.prefix(key, desc.level) == desc.start:
                site = self.pages[desc.level, desc.start]
                proof, nodes = site.active.lookup(key)
                parts.append(nodes)
                s = p.slot(key, desc.level)
                child = site.edges.get(s)
                siblings = bm.prove(site.tree, 1 << s).siblings if child else ()
                path.append(eager.Visit(desc, proof, p.seal(child) if child else None, siblings))
                desc = child
            else:
                path.append(eager.Visit(desc, None, None, ()))
                if type(desc) is eager.Tip and desc.key == key:
                    parts.append((self.tips[key].top.history,))
                break
        nodes = [v for part in reversed(parts) for v in part]
        return eager.Evidence(tuple(path), hist.prove(nodes, low, high, latest))
