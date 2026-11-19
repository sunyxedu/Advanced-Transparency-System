"""Rekey a chronological buffer only upon an exact foreign-key tag collision."""

from dataclasses import dataclass, replace
from secrets import SystemRandom

import nested_buffer as buf
from packed_digit_runs import require


@dataclass(frozen=True, slots=True)
class State:
    salt: int
    header: buf.Header


@dataclass(frozen=True, slots=True)
class Change:
    salt: int
    heads: buf.Positions


@dataclass(frozen=True, slots=True)
class Update:
    change: Change | None
    admission: buf.Update


def unique_tags(layout, keys):
    tags = 0
    for i, key in enumerate(keys):
        tag = layout.tag(key)
        if layout.equal_bits(tags, i, tag):
            return None
        tags |= tag << (i*(layout.bits+1))
    return tags


def prepare_change(base, state, key, change):
    old = base.salted(state.salt)
    new = base.salted(change.salt)
    header = state.header
    ranks = [old.rank(header, slot) for slot in range(header.lanes)]
    entries = buf.positions(header, ranks, change.heads)
    keys = [entries[i].key for i in ranks]
    require(key not in keys and any(old.tag(k) == old.tag(key) for k in keys),
            "rekey without a new colliding key")
    tags = unique_tags(new, keys+[key])
    require(tags is not None, "replacement salt still has a collision")
    old_fields = (1 << ((base.bits+1)*header.lanes))-1
    return new, replace(header, tags=tags & old_fields)


def append(base, state, key, child, proof):
    require(base.bits >= 2*(base.capacity-1).bit_length()+1 and type(state) is State
            and type(proof) is Update, "invalid injective-buffer update")
    if proof.change is None:
        layout, before = base.salted(state.salt), state.header
    else:
        require(type(proof.change) is Change, "bad salt transition")
        layout, before = prepare_change(base, state, key, proof.change)
    after = buf.append(layout, before, key, child, proof.admission)
    require(after.lanes == before.lanes or next(layout.slots(before, key), None) is None,
            "a new key would share an existing tag")
    return State(layout.a, after)


def find(base, state, key, proof):
    layout = base.salted(state.salt)
    require(sum(1 for _ in layout.slots(state.header, key)) <= 1, "non-injective local lookup")
    return buf.find(layout, state.header, key, proof)[1]


class Archive:
    def __init__(self, layout, rng=None):
        require(layout.bits >= 2*(layout.capacity-1).bit_length()+1, "insufficient tag space")
        self.base = layout
        self.rng = SystemRandom() if rng is None else rng
        self.inner = buf.Archive(layout)
        self.state = State(layout.a, self.inner.state)
        self.draws = self.rebuilds = 0

    def add(self, key, child):
        layout, before = self.inner.layout, self.inner.state
        change = None
        if key not in self.inner.groups and next(layout.slots(before, key), None) is not None:
            ranks = [layout.rank(before, s) for s in range(before.lanes)]
            heads = self.inner.proof(ranks)
            keys = [self.inner.rows[i].key for i in ranks]+[key]
            while True:
                self.draws += 1
                candidate = layout.salted(self.rng.getrandbits(layout.width) | 1)
                if unique_tags(candidate, keys) is not None:
                    break
            change = Change(candidate.a, heads)
            self.inner.layout, self.inner.state = prepare_change(self.base, self.state, key, change)
            self.rebuilds += 1
        op = Update(change, self.inner.add(key, child))
        self.state = State(self.inner.layout.a, self.inner.state)
        return op

    def lookup(self, key):
        return self.inner.lookup(key)

    def discharge(self):
        return self.inner.discharge()
