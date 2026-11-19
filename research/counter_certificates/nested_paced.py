"""Route at most one frozen key at each level on each original summary admission."""

from dataclasses import dataclass
from hashlib import sha256
from secrets import SystemRandom
from struct import pack

import bitmap_merkle as bm
import nested_bounded_buffer as local
import nested_buffer as buf
import nested_frozen as frozen
import nested_postings as hist
import nested_routing as eager
import nested_terminal as terminal
from packed_digit_runs import require
from vindex_history import digest


@dataclass(frozen=True, slots=True)
class Current:
    slot: int
    root: bytes


@dataclass(frozen=True, slots=True)
class Page:
    level: int
    start: int
    active: local.State
    frozen: frozen.State | None
    bitmap: int
    tree: bytes
    current: Current | None


class Profile(eager.Profile):
    def local_bytes(self, v):
        h = v.header
        require(0 <= h.lanes <= h.count <= self.layout.capacity and digest(h.tape), "invalid buffer counts")
        return (self.word(v.salt)+bytes([v.mode])+self.word(v.order)+pack(">II", h.count, h.lanes)
                +self.word(h.tags)+self.word(h.ranks)+h.tape)

    def seal(self, desc):
        if type(desc) is not Page:
            return super().seal(desc)
        require(0 <= desc.level < self.depth and self.prefix(desc.start, desc.level) == desc.start
                and desc.active.header.count < self.layout.capacity and 0 <= desc.bitmap < 1 << self.arity
                and digest(desc.tree), "invalid paced page")
        body = bytes([desc.level])+self.word(desc.start)+self.local_bytes(desc.active)
        q = desc.frozen
        body += bytes([q is not None])
        if q is not None:
            require(0 <= q.sent < q.dense.header.count and digest(q.chain), "invalid frozen cursor")
            body += self.local_bytes(q.dense)+self.word(q.ranks)+pack(">I", q.sent)+q.chain
        body += self.word(desc.bitmap)+desc.tree+bytes([desc.current is not None])
        if desc.current is not None:
            c = desc.current
            require(q is not None and 0 <= c.slot < self.arity and digest(c.root), "invalid active child")
            body += bytes([c.slot])+c.root
        return sha256(self.domain+b"NPACED01"+body).digest()

    def position(self, first, start, old, key):
        witness = eager.Page(old.level, old.start, self.empty, 0, bm.EMPTY) if type(old) is Page else old
        return self.place(first, start, witness, [(key, None)])


@dataclass(frozen=True, slots=True)
class Send:
    message: frozen.Message
    cut: bm.Cut | None
    child: object


@dataclass(frozen=True, slots=True)
class Call:
    old: object
    sent: Send | None
    admission: object
    closed: object


def verify(p, first, start, prior, key, child, op):
    require(type(op) is Call and p.seal(op.old) == prior, "unbound paced spatial transition")
    old = op.old
    level, base = p.position(first, start, old, key)
    if level == p.depth:
        require(op.sent is None and op.closed is None and (old is None or type(old) is eager.Tip),
                "unexpected terminal pacing data")
        return eager.Tip(base, terminal.append(old.head if old else None, child, op.admission))
    if type(old) is Page and old.level == level:
        active, waiting, mask, root, current = old.active, old.frozen, old.bitmap, old.tree, old.current
    else:
        active, waiting, current = p.empty, None, None
        point = None if old is None else (old.key if type(old) is eager.Tip else old.start)
        mask, root = (0, bm.EMPTY) if old is None else (1 << p.slot(point, level), prior)
    if waiting is None:
        require(op.sent is None and current is None, "unexpected paced send")
    else:
        require(type(op.sent) is Send, "missing a frozen send")
        msg, cut = op.sent.message, op.sent.cut
        waiting = frozen.release(waiting, msg)
        slot = p.slot(msg.key, level)
        bit = 1 << slot
        known = None
        if current is None or msg.last:
            known = bm.old_values(mask, bit, cut)
        else:
            require(cut is None, "unnecessary child-table path")
        if current is None:
            previous = known.get(slot, eager.NIL)
            if not msg.last:
                a, _ = bm.roots(mask, bit, known, known, cut.siblings)
                require(a == root, "unbound initial child root")
        else:
            require(current.slot == slot, "out-of-order frozen child")
            previous = current.root
        new = p.seal(verify(p, level+1, p.prefix(msg.key, level+1), previous, msg.key, msg.ref, op.sent.child))
        if msg.last:
            a, b = bm.roots(mask, bit, known, {slot: new}, cut.siblings)
            require(a == root, "unbound closing child vector")
            current, mask, root = None, mask | bit, b
        else:
            current = Current(slot, new)
    active = local.append(p.layout, active, key, child, op.admission)
    if active.header.count == p.layout.capacity:
        require(waiting is None and current is None, "prior frozen generation exceeded its service window")
        entries = buf.flush(p.layout.salted(active.salt), active.header, op.closed)
        waiting, _ = frozen.construct(p, level, active, entries)
        active = p.empty
    else:
        require(op.closed is None, "unnecessary freeze proof")
    return Page(level, base, active, waiting, mask, root, current)


@dataclass(frozen=True, slots=True)
class Visit:
    desc: object
    active: object
    pending: object
    edge: bytes | None
    siblings: tuple


def read(p, root, key, low, high, latest, proof):
    p.word(key)
    require(type(proof) is eager.Evidence and type(proof.path) is tuple and len(proof.path) <= p.depth+1,
            "invalid paced read")
    heads = []
    first = 0
    for v in proof.path:
        require(type(v) is Visit and v.desc is not None and root != eager.NIL and p.seal(v.desc) == root,
                "wrong paced read node")
        d = v.desc
        root = eager.NIL
        if type(d) is Page and p.prefix(key, d.level) == d.start:
            require(first <= d.level, "backtracking paced path")
            first = d.level+1
            a = local.find(p.layout, d.active, key, v.active)
            b = frozen.found(p, d.frozen, key, v.pending)
            heads.extend(x.ref for x in (a, b) if x is not None)
            slot = p.slot(key, d.level)
            if d.current is not None and slot == d.current.slot:
                require(v.edge is None and v.siblings == (), "substituted old in-progress child")
                root = d.current.root
            else:
                bm.verify_point(d.bitmap, d.tree, slot, v.edge, v.siblings)
                if v.edge is not None:
                    require(v.edge != eager.NIL, "empty occupied slot")
                    root = v.edge
        else:
            require(v.active is None and v.pending is None and v.edge is None and v.siblings == (),
                    "irrelevant paced evidence")
            if type(d) is eager.Tip and d.key == key:
                heads.append(d.head.ref)
    require(root == eager.NIL, "truncated paced path")
    return hist.read(tuple(reversed(heads)), low, high, latest, proof.history)


class Live(eager.Live):
    def __init__(self, p, rng, edges):
        super().__init__(p, rng, edges)
        self.waiting = self.current = None


class Archive:
    def __init__(self, profile, rng=None):
        self.p = profile
        self.rng = SystemRandom() if rng is None else rng
        self.pages, self.tips, self.top = {}, {}, None

    @property
    def root(self):
        return self.p.seal(self.top)

    def add(self, key, child):
        self.top, proof = self.rewrite(0, 0, self.top, key, child)
        return proof

    def rewrite(self, first, start, old, key, child):
        p = self.p
        level, base = p.position(first, start, old, key)
        if level == p.depth:
            if base not in self.tips:
                self.tips[base] = terminal.Archive()
            end = self.tips[base]
            op = end.add(child)
            return eager.Tip(base, end.top.item), Call(old, None, op, None)
        where = level, base
        if type(old) is not Page or old.level != level:
            edges = {}
            if old is not None:
                point = old.key if type(old) is eager.Tip else old.start
                edges[p.slot(point, level)] = old
            require(where not in self.pages, "duplicate paced branch")
            self.pages[where] = Live(p, self.rng, edges)
        site = self.pages[where]
        sent = None
        if site.waiting is not None:
            msg, body = site.waiting.pop()
            slot = p.slot(msg.key, level)
            cut = bm.prove(site.tree, 1 << slot) if site.current is None or msg.last else None
            prior = site.edges.get(slot) if site.current is None else site.current[1]
            target, sub = self.rewrite(level+1, p.prefix(msg.key, level+1), prior, msg.key, body)
            if msg.last:
                site.edges[slot] = target
                site.tree = bm.put(site.tree, slot, p.seal(target))
                site.current = None
            else:
                site.current = (slot, target)
            if site.waiting.state is None:
                site.waiting = None
            sent = Send(msg, cut, sub)
        op = site.local.add(key, child)
        closed = None
        if site.local.state.header.count == p.layout.capacity:
            require(site.waiting is None and site.current is None, "native pacing overrun")
            payloads, closed = site.local.discharge()
            active = site.local.state
            entries = buf.flush(p.layout.salted(active.salt), active.header, closed)
            site.waiting = frozen.Archive(p, level, active, entries, payloads)
            site.local = local.Archive(p.layout, self.rng)
        current = Current(site.current[0], p.seal(site.current[1])) if site.current is not None else None
        view = Page(level, base, site.local.state, site.waiting.state if site.waiting else None,
                    bm.mask_of(site.tree), bm.root(site.tree), current)
        return view, Call(old, sent, op, closed)

    def open(self, key, low, high, latest):
        p, desc = self.p, self.top
        path, heads = [], []
        while desc is not None:
            if type(desc) is Page and p.prefix(key, desc.level) == desc.start:
                site = self.pages[desc.level, desc.start]
                active = site.local.lookup(key)
                if key in site.local.inner.groups:
                    heads.append(site.local.inner.groups[key].root())
                waiting = site.waiting.lookup(key) if site.waiting else None
                if frozen.found(p, desc.frozen, key, waiting) is not None:
                    heads.append(site.waiting.nodes[key])
                slot = p.slot(key, desc.level)
                if site.current is not None and site.current[0] == slot:
                    edge, siblings, child = None, (), site.current[1]
                else:
                    child = site.edges.get(slot)
                    edge = p.seal(child) if child else None
                    siblings = bm.prove(site.tree, 1 << slot).siblings if child else ()
                path.append(Visit(desc, active, waiting, edge, siblings))
                desc = child
            else:
                path.append(Visit(desc, None, None, None, ()))
                if type(desc) is eager.Tip and desc.key == key:
                    heads.append(self.tips[key].top.history)
                break
        return eager.Evidence(tuple(path), hist.prove(list(reversed(heads)), low, high, latest))
