"""One salt draw per buffer, then an exact packed order with authenticated neighboring full keys."""

from dataclasses import dataclass
from secrets import SystemRandom

import nested_buffer as buf
import nested_perfect_buffer as perfect
from packed_digit_runs import require


@dataclass(frozen=True, slots=True)
class State:
    salt: int
    header: buf.Header
    mode: int = 0
    order: int = 0


@dataclass(frozen=True, slots=True)
class Lookup:
    index: int | None
    positions: buf.Positions | None


@dataclass(frozen=True, slots=True)
class Change:
    candidate: int | None
    heads: buf.Positions


@dataclass(frozen=True, slots=True)
class Update:
    change: Change | None
    index: int | None
    admission: buf.Update


def lane(base, order, i):
    return (order >> (i*base.rank_bits)) & base.rank_mask


def neighbors(base, state, i):
    require(type(i) is int and 0 <= i <= state.header.lanes, "invalid lower-bound rank")
    return [lane(base, state.order, j) for j in range(max(0, i-1), min(i+1, state.header.lanes))]


def locate(base, state, key, proof):
    require(type(proof) is Lookup, "invalid local lookup")
    if state.mode != 2:
        require(state.mode in (0, 1) and proof.index is None, "unexpected ordered rank")
        return buf.find(base.salted(state.salt), state.header, key, proof.positions)
    i = proof.index
    slots = neighbors(base, state, i)
    ranks = [base.rank(state.header, s) for s in slots]
    entries = buf.positions(state.header, ranks, proof.positions)
    require(i == 0 or entries[ranks[0]].key < key, "wrong ordered predecessor")
    if i < state.header.lanes:
        successor = entries[ranks[-1]]
        require(key <= successor.key, "wrong ordered successor")
        if successor.key == key:
            return slots[-1], successor
    return state.header.lanes, None


def find(base, state, key, proof):
    return locate(base, state, key, proof)[1]


def switch(base, old, key, change):
    if change is None:
        return old
    require(type(change) is Change and old.mode in (0, 1), "unexpected local reindex")
    h, layout = old.header, base.salted(old.salt)
    ranks = [base.rank(h, slot) for slot in range(h.lanes)]
    heads = buf.positions(h, ranks, change.heads)
    keys = [heads[i].key for i in ranks]
    require(key not in keys and any(layout.tag(k) == layout.tag(key) for k in keys), "spurious tag repair")
    if old.mode == 0:
        replacement = base.salted(change.candidate)
        tags = perfect.unique_tags(replacement, keys+[key])
        if tags is not None:
            mask = (1 << ((base.bits+1)*h.lanes))-1
            return State(replacement.a, buf.Header(h.count, h.lanes, tags & mask, h.ranks, h.tape), 1)
    else:
        require(change.candidate is None, "more than one salt draw in a buffer epoch")
    order = sum(s << (i*base.rank_bits) for i, s in enumerate(sorted(range(h.lanes), key=keys.__getitem__)))
    return State(old.salt, h, 2, order)


def admit(base, before, key, child, index, proof):
    layout = base.salted(before.salt)
    slot, prior = locate(base, before, key, Lookup(index, proof.candidates))
    h = buf.append_at(layout, before.header, key, child, proof, slot, prior)
    order = before.order
    if prior is None:
        if before.mode == 2:
            shift = index*base.rank_bits
            low = (1 << shift)-1
            order = (order & low) | (slot << shift) | ((order & ~low) << base.rank_bits)
        else:
            require(next(layout.slots(before.header, key), None) is None, "unrepaired local collision")
    return State(before.salt, h, before.mode, order)


def append(base, state, key, child, proof):
    require(type(proof) is Update, "invalid bounded-buffer operation")
    before = switch(base, state, key, proof.change)
    return admit(base, before, key, child, proof.index, proof.admission)


class Archive:
    def __init__(self, layout, rng=None):
        require(layout.bits >= 3*(layout.capacity-1).bit_length()+1, "insufficient amortized tag width")
        self.base = layout
        self.rng = SystemRandom() if rng is None else rng
        self.inner = buf.Archive(layout)
        self.state = State(layout.a, buf.EMPTY)

    def opening(self, state, key):
        if state.mode != 2:
            layout = self.base.salted(state.salt)
            ranks = [layout.rank(state.header, s) for s in layout.slots(state.header, key)]
            return Lookup(None, self.inner.proof(ranks))
        lo, hi = 0, state.header.lanes
        while lo < hi:
            mid = (lo+hi)//2
            pos = self.base.rank(state.header, lane(self.base, state.order, mid))
            if self.inner.rows[pos].key < key:
                lo = mid+1
            else:
                hi = mid
        ranks = [self.base.rank(state.header, s) for s in neighbors(self.base, state, lo)]
        return Lookup(lo, self.inner.proof(ranks))

    def lookup(self, key):
        return self.opening(self.state, key)

    def add(self, key, child):
        old = self.state
        layout = self.base.salted(old.salt)
        change = None
        if old.mode != 2 and key not in self.inner.groups and next(layout.slots(old.header, key), None) is not None:
            ranks = [layout.rank(old.header, s) for s in range(old.header.lanes)]
            candidate = (self.rng.getrandbits(layout.width) | 1) if old.mode == 0 else None
            change = Change(candidate, self.inner.proof(ranks))
        before = switch(self.base, old, key, change)
        opening = self.opening(before, key)
        op = self.inner.record(key, child, opening.positions)
        self.state = admit(self.base, before, key, child.ref, opening.index, op)
        self.inner.layout, self.inner.state = self.base.salted(self.state.salt), self.state.header
        return Update(change, opening.index, op)

    def discharge(self):
        return self.inner.discharge()
