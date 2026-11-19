"""Whole-buffer spatial routing with authenticated coalescence and arbitrary past-key windows."""

from dataclasses import dataclass
from hashlib import sha256
from secrets import SystemRandom
from struct import pack

import bitmap_merkle as bm
import nested_buffer as buf
import nested_bounded_buffer as local
import nested_postings as hist
import nested_terminal as terminal
from packed_digit_runs import require
from vindex_history import digest


NIL = sha256(b"NPROUTE0").digest()


@dataclass(frozen=True, slots=True)
class Tip:
    key: int
    head: terminal.Item


@dataclass(frozen=True, slots=True)
class Page:
    level: int
    start: int
    local: local.State
    mask: int
    children: bytes


class Profile:
    def __init__(self, width, bits, capacity, tags):
        require(1 <= bits <= 8 and 1 << bits <= capacity, "unsupported spatial arity")
        self.layout = buf.Layout(width, capacity, tags, 1)
        require(tags >= 3*(capacity-1).bit_length()+1, "insufficient amortized tag width")
        self.width, self.bits, self.arity = width, bits, 1 << bits
        self.depth = (width+bits-1)//bits
        self.word_bytes = (width+7)//8
        self.domain = b"NPROUT01"+pack(">HHHH", width, bits, capacity, tags)
        self.empty = local.State(1, buf.EMPTY)

    def word(self, value):
        require(type(value) is int and 0 <= value < 1 << self.width, "bad spatial word")
        return value.to_bytes(self.word_bytes, "big")

    def prefix(self, key, level):
        shift = (self.depth-level)*self.bits
        return (key >> shift) << shift

    def slot(self, key, level):
        return (key >> ((self.depth-level-1)*self.bits)) & (self.arity-1)

    def seal(self, desc):
        if desc is None:
            return NIL
        if type(desc) is Tip:
            return sha256(self.domain+b"L"+self.word(desc.key)+desc.head.encode()).digest()
        require(type(desc) is Page and 0 <= desc.level < self.depth and
                self.prefix(desc.start, desc.level) == desc.start and 0 <= desc.mask < 1 << self.arity
                and digest(desc.children), "invalid spatial page")
        h = desc.local.header
        require(0 <= h.lanes <= h.count < self.layout.capacity and digest(h.tape), "bad partial buffer")
        body = self.word(desc.start)+bytes([desc.level])+self.word(desc.local.salt)+pack(">II", h.count, h.lanes)
        body += bytes([desc.local.mode])+self.word(desc.local.order)
        body += self.word(h.tags)+self.word(h.ranks)+h.tape+self.word(desc.mask)+desc.children
        return sha256(self.domain+b"P"+body).digest()

    def place(self, first, prefix, old, rows):
        require(rows and all(self.prefix(k, first) == prefix and 0 <= k < 1 << self.width for k, _ in rows),
                "input outside its routed prefix")
        points = [k for k, _ in rows]
        if old is not None:
            prior = old.key if type(old) is Tip else old.start
            require(self.prefix(prior, first) == prefix, "old subtree outside incoming edge")
            points.append(prior)
        lo, hi = min(points), max(points)
        level = self.depth if lo == hi else self.depth-1-((lo ^ hi).bit_length()-1)//self.bits
        if type(old) is Page:
            level = min(level, old.level)
        require(first <= level <= self.depth, "invalid compressed branch")
        return level, self.prefix(lo, level)


def vector(profile, entries):
    nodes = [None]*profile.arity
    for slot, value in entries:
        require(type(slot) is int and 0 <= slot < profile.arity and nodes[slot] is None
                and digest(value) and value != NIL, "invalid old spatial edge")
        nodes[slot] = bm.Node(1 << slot, value)
    while len(nodes) > 1:
        nodes = [bm.fork(nodes[i], nodes[i+1]) for i in range(0, len(nodes), 2)]
    return nodes[0]


def groups(profile, level, rows):
    out = {}
    for key, item in rows:
        out.setdefault(profile.slot(key, level), []).append((key, item))
    return out


@dataclass(frozen=True, slots=True)
class Discharge:
    heads: object
    edges: tuple
    children: tuple


@dataclass(frozen=True, slots=True)
class Call:
    old: object
    steps: tuple
    full: Discharge | None


def verify_call(p, first, start, prior, rows, proof):
    require(type(proof) is Call and p.seal(proof.old) == prior and type(proof.steps) is tuple
            and len(rows) == len(proof.steps) <= p.layout.capacity, "unbound spatial transition")
    old = proof.old
    level, base = p.place(first, start, old, rows)
    if level == p.depth:
        require(proof.full is None and (old is None or type(old) is Tip and old.key == base),
                "invalid terminal input")
        head = old.head if old else None
        for (_, ref), step in zip(rows, proof.steps, strict=True):
            head = terminal.append(head, ref, step)
        return Tip(base, head)
    if type(old) is Page and old.level == level:
        state, mask, root = old.local, old.mask, old.children
    else:
        state = p.empty
        occupant = None if old is None else (old.key if type(old) is Tip else old.start)
        mask, root = (0, bm.EMPTY) if old is None else (1 << p.slot(occupant, level), prior)
    ran = False
    only = None
    for (key, ref), step in zip(rows, proof.steps, strict=True):
        state = local.append(p.layout, state, key, ref, step)
        if state.header.count == p.layout.capacity:
            release = proof.full
            require(not ran and type(release) is Discharge and type(release.edges) is tuple
                    and type(release.children) is tuple, "missing whole-buffer discharge")
            released = buf.flush(p.layout.salted(state.salt), state.header, release.heads)
            tree = vector(p, release.edges)
            require(bm.mask_of(tree) == mask and bm.root(tree) == root, "wrong old spatial vector")
            entries = dict(release.edges)
            buckets = groups(p, level, [(v.key, v.ref) for v in released])
            require(len(release.children) == len(buckets), "wrong number of child discharges")
            for (slot, part), child in zip(buckets.items(), release.children, strict=True):
                prefix = p.prefix(part[0][0], level+1)
                only = verify_call(p, level+1, prefix, entries.get(slot, NIL), part, child)
                entries[slot] = p.seal(only)
            tree = vector(p, entries.items())
            mask, root, state, ran = bm.mask_of(tree), bm.root(tree), p.empty, True
    require(ran == (proof.full is not None), "unexpected whole-buffer discharge")
    if ran and not state.header.count and mask.bit_count() == 1:
        return only
    return Page(level, base, state, mask, root)


class Live:
    def __init__(self, p, rng, edges):
        self.local = local.Archive(p.layout, rng)
        self.edges = edges
        self.tree = None
        if edges:
            slot, old = next(iter(edges.items()))
            self.tree = bm.Node(1 << slot, p.seal(old))


@dataclass(frozen=True, slots=True)
class Visit:
    descriptor: object
    lane: object
    next_root: bytes | None
    siblings: tuple


@dataclass(frozen=True, slots=True)
class Evidence:
    path: tuple
    history: tuple


def read(p, root, key, lo, hi, latest, proof):
    p.word(key)
    require(type(proof) is Evidence and type(proof.path) is tuple and len(proof.path) <= p.depth+1,
            "invalid spatial history path")
    heads = []
    next_root = root
    first = 0
    for v in proof.path:
        require(type(v) is Visit and v.descriptor is not None and next_root != NIL
                and p.seal(v.descriptor) == next_root, "wrong authenticated spatial node")
        d = v.descriptor
        next_root = NIL
        if type(d) is Page and p.prefix(key, d.level) == d.start:
            require(first <= d.level, "backtracking spatial path")
            first = d.level+1
            value = local.find(p.layout, d.local, key, v.lane)
            if value is not None:
                heads.append(value.ref)
            slot = p.slot(key, d.level)
            bm.verify_point(d.mask, d.children, slot, v.next_root, v.siblings)
            if v.next_root is not None:
                require(v.next_root != NIL, "noncanonical spatial edge")
                next_root = v.next_root
        else:
            require(v.lane is None and v.next_root is None and v.siblings == (), "unused spatial opening")
            if type(d) is Tip and d.key == key:
                heads.append(d.head.ref)
    require(next_root == NIL, "missing spatial path")
    return hist.read(tuple(reversed(heads)), lo, hi, latest, proof.history)


class Archive:
    def __init__(self, profile, rng=None):
        self.p = profile
        self.rng = SystemRandom() if rng is None else rng
        self.pages, self.tips, self.top = {}, {}, None

    @property
    def root(self):
        return self.p.seal(self.top)

    def add(self, rows):
        require(0 < len(rows) <= self.p.layout.capacity, "invalid incoming source group")
        self.top, proof = self.rewrite(0, 0, self.top, rows)
        return proof

    def rewrite(self, first, start, old, rows):
        p = self.p
        level, base = p.place(first, start, old, rows)
        if level == p.depth:
            if base not in self.tips:
                self.tips[base] = terminal.Archive()
            end = self.tips[base]
            steps = tuple(end.add(n) for _, n in rows)
            return Tip(base, end.top.item), Call(old, steps, None)
        where = (level, base)
        if type(old) is not Page or old.level != level:
            edges = {}
            if old is not None:
                key = old.key if type(old) is Tip else old.start
                edges[p.slot(key, level)] = old
            require(where not in self.pages, "duplicate native spatial branch")
            self.pages[where] = Live(p, self.rng, edges)
        node = self.pages[where]
        steps, release = [], None
        for key, child in rows:
            steps.append(node.local.add(key, child))
            if node.local.state.header.count == p.layout.capacity:
                heads, opening = node.local.discharge()
                before = tuple((s, p.seal(v)) for s, v in node.edges.items())
                children = []
                for slot, part in groups(p, level, heads).items():
                    sub, op = self.rewrite(level+1, p.prefix(part[0][0], level+1), node.edges.get(slot), part)
                    node.edges[slot] = sub
                    children.append(op)
                release = Discharge(opening, before, tuple(children))
                node.tree = vector(p, ((s, p.seal(v)) for s, v in node.edges.items()))
                node.local = local.Archive(p.layout, self.rng)
        state = node.local.state
        if release is not None and not state.header.count and len(node.edges) == 1:
            new = next(iter(node.edges.values()))
            del self.pages[where]
        else:
            new = Page(level, base, state, bm.mask_of(node.tree), bm.root(node.tree))
        return new, Call(old, tuple(steps), release)

    def open(self, key, lo, hi, latest):
        p, d = self.p, self.top
        path, heads = [], []
        while d is not None:
            if type(d) is Page and p.prefix(key, d.level) == d.start:
                live = self.pages[d.level, d.start]
                lane = live.local.lookup(key)
                if key in live.local.inner.groups:
                    heads.append(live.local.inner.groups[key].root())
                slot = p.slot(key, d.level)
                child = live.edges.get(slot)
                siblings = bm.prove(live.tree, 1 << slot).siblings if child else ()
                path.append(Visit(d, lane, p.seal(child) if child else None, siblings))
                d = child
            else:
                path.append(Visit(d, None, None, ()))
                if type(d) is Tip and d.key == key:
                    heads.append(self.tips[key].top.history)
                break
        return Evidence(tuple(path), hist.prove(list(reversed(heads)), lo, hi, latest))
