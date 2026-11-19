"""Keep short partial histories literal and authenticate only endpoints of a batch."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

import nested_bounded_buffer as indexed
import nested_buffer as buf
import nested_postings as hist
from packed_digit_runs import require


@dataclass(frozen=True, slots=True)
class Literal:
    size: int
    tags: int
    body: object


EMPTY = Literal(0, 0, None)


def count(state):
    return state.size if type(state) is Literal else state.header.count


def compact_ref(ref):
    require(type(ref) is hist.Ref, "invalid pending history head")
    full = ref.encode()
    return b"\x00"+full[:8]+ref.root if ref.count == 1 else b"\x01"+full


def literal(p, rows):
    n = len(rows)
    require(n <= p.cutoff, "literal part exceeds its limit")
    if n == 0:
        return EMPTY
    if n == 1:
        return Literal(1, 0, rows[0])
    bits = p.literal_bits
    tags, body = 0, bytearray(b"CPARRAY1"+pack(">H", n))
    for i, (key, ref) in enumerate(rows):
        tags |= (key & ((1 << bits)-1)) << (i*bits)
        body.extend(p.word(key))
        body.extend(compact_ref(ref))
    return Literal(n, tags, sha256(bytes(body)).digest())


def open_literal(p, state, proof):
    if state.size <= 1:
        require(proof is None, "unnecessary literal body")
        return () if state.size == 0 else (state.body,)
    require(type(proof) is tuple and len(proof) == state.size and literal(p, proof) == state,
            "wrong literal array")
    return proof


def possible(p, state, key):
    if state.size <= 1:
        return state.size == 1 and state.body[0] == key
    bits = p.literal_bits
    mask = (1 << bits)-1
    return any((state.tags >> (i*bits)) & mask == key & mask for i in range(state.size))


def lookup(p, state, key, proof):
    if type(state) is Literal:
        if not possible(p, state, key):
            require(proof is None, "unexpected excluded literal")
            return ()
        return tuple(ref for k, ref in open_literal(p, state, proof) if k == key)
    entry = indexed.find(p.layout, state, key, proof)
    return () if entry is None else (entry.ref,)


@dataclass(frozen=True, slots=True)
class SortOrder:
    indices: tuple


def slots(p, keys, plan):
    if p.cutoff == p.layout.capacity:
        require(plan is None, "unexpected small grouping hint")
        unique, ids = [], []
        for key in keys:
            if key not in unique:
                unique.append(key)
            ids.append(unique.index(key))
        return unique, ids
    if type(plan) is SortOrder:
        require(type(plan.indices) is tuple and len(plan.indices) == len(keys), "wrong permutation length")
        last, group = None, -1
        classes = [-1]*len(keys)
        for i in plan.indices:
            require(type(i) is int and 0 <= i < len(keys) and classes[i] == -1, "invalid key permutation")
            key = keys[i]
            require(last is None or last <= key, "unordered closure keys")
            group += last != key
            classes[i], last = group, key
        lanes = [-1]*(group+1)
        unique, ids = [], []
        for key, cls in zip(keys, classes, strict=True):
            if lanes[cls] == -1:
                lanes[cls] = len(unique)
                unique.append(key)
            ids.append(lanes[cls])
        return unique, ids
    grouped = tag_slots(p.layout.salted(plan), keys)
    require(grouped is not None, "foreign key at closing tag")
    return grouped


def tag_slots(lay, keys):
    tags, unique, ids = 0, [], []
    for key in keys:
        tag = lay.tag(key)
        equal = lay.equal_bits(tags, len(unique), tag)
        if equal:
            slot = (equal.bit_length()-1)//(lay.bits+1)
            if unique[slot] != key:
                return None
        else:
            slot = len(unique)
            tags |= tag << (slot*(lay.bits+1))
            unique.append(key)
        ids.append(slot)
    return unique, ids


@dataclass(frozen=True, slots=True)
class Closing:
    opening: object
    grouping: object
    peaks: tuple


def close(p, state, rows, proof):
    require(type(proof) is Closing and type(proof.peaks) is tuple
            and count(state)+len(rows) == p.layout.capacity, "wrong closure endpoints")
    if type(state) is Literal:
        old = ()
        rows = (*open_literal(p, state, proof.opening), *rows)
    else:
        h = state.header
        ranks = [p.layout.rank(h, s) for s in range(h.lanes)]
        entries = buf.positions(h, ranks, proof.opening)
        old = tuple(entries[i] for i in ranks)
    keys = [e.key for e in old]+[k for k, _ in rows]
    unique, ids = slots(p, keys, proof.grouping)
    require(ids[:len(old)] == list(range(len(old))), "duplicate old full-key lane")
    counts = [0]*len(unique)
    roots = [None]*len(unique)
    peaks = [None]*len(unique)
    for i, e in enumerate(old):
        counts[i], roots[i] = e.inputs, e.ref
    openings = iter(proof.peaks)
    for slot, (_, ref) in zip(ids[len(old):], rows, strict=True):
        ref.encode()
        if peaks[slot] is None:
            n = counts[slot]
            if n.bit_count() <= 1:
                peaks[slot] = [roots[slot]] if n else []
            else:
                parts = next(openings, None)
                require(type(parts) is tuple and len(parts) == n.bit_count()
                        and hist.fold(parts, hist.join) == roots[slot], "unbound old history frontier")
                peaks[slot] = list(parts)
        hist.carry(counts[slot], peaks[slot], ref, hist.join)
        counts[slot] += 1
    end = object()
    require(next(openings, end) is end, "extra closing frontiers")
    return tuple((k, roots[i] if peaks[i] is None else hist.fold(peaks[i], hist.join))
                 for i, k in enumerate(unique))


@dataclass(frozen=True, slots=True)
class Partial:
    opening: object
    steps: tuple


def advance(p, state, rows, proof):
    if not rows:
        require(proof is None, "unused partial witness")
        return state
    require(type(proof) is Partial and type(proof.steps) is tuple
            and count(state)+len(rows) < p.layout.capacity, "bad partial endpoints")
    if type(state) is Literal:
        old = open_literal(p, state, proof.opening)
        if len(old)+len(rows) <= p.cutoff:
            require(not proof.steps, "unnecessary indexed admissions")
            combined = list(old)
            for k, ref in rows:
                ref.encode()
                prev = next((v for key, v in reversed(combined) if key == k), None)
                require(prev is None or prev.last < ref.first, "unordered pending histories")
                combined.append((k, ref))
            return literal(p, combined)
        rows = (*old, *rows)
        state = indexed.State(1, buf.EMPTY)
    else:
        require(proof.opening is None, "unneeded indexed opening")
    require(len(rows) == len(proof.steps), "missing promoted admissions")
    for (key, ref), op in zip(rows, proof.steps, strict=True):
        state = indexed.append(p.layout, state, key, ref, op)
    return state


class Archive:
    def __init__(self, p, rng):
        self.p, self.rng = p, rng
        self.state, self.plain, self.index = EMPTY, [], None

    def old_literal(self):
        return tuple((k, n.ref) for k, n in self.plain) if len(self.plain) > 1 else None

    def advance(self, rows):
        if not rows:
            return None
        opening = None
        if self.index is None:
            opening = self.old_literal()
            self.plain.extend(rows)
            if len(self.plain) <= self.p.cutoff:
                self.state = literal(self.p, [(k, n.ref) for k, n in self.plain])
                return Partial(opening, ())
            rows, self.plain = self.plain, []
            self.index = indexed.Archive(self.p.layout, self.rng)
        steps = tuple(self.index.add(k, n) for k, n in rows)
        self.state = self.index.state
        return Partial(opening, steps)

    def discharge(self, rows):
        p = self.p
        if self.index is None:
            opening = self.old_literal()
            rows = [*self.plain, *rows]
            groups = []
        else:
            h = self.state.header
            ranks = [p.layout.rank(h, j) for j in range(h.lanes)]
            opening = self.index.inner.proof(ranks)
            groups = [(self.index.inner.rows[i].key, self.index.inner.groups[self.index.inner.rows[i].key])
                      for i in ranks]
        keys = [key for key, _ in groups]+[key for key, _ in rows]
        if p.cutoff == p.layout.capacity:
            plan = None
            unique, ids = slots(p, keys, plan)
        elif getattr(p,"ordered_closures",False):
            plan=SortOrder(tuple(sorted(range(len(keys)),key=keys.__getitem__)))
            unique,ids=slots(p,keys,plan)
        else:
            plan = self.rng.getrandbits(p.width) | 1
            grouped = tag_slots(p.layout.salted(plan), keys)
            if grouped is None:
                plan = SortOrder(tuple(sorted(range(len(keys)), key=keys.__getitem__)))
                grouped = slots(p, keys, plan)
            unique, ids = grouped
        old_count = len(groups)
        all_groups = [g for _, g in groups]+[hist.Group() for _ in unique[old_count:]]
        used, peaks = set(), []
        for slot, (_, node) in zip(ids[old_count:], rows, strict=True):
            group = all_groups[slot]
            if slot < old_count and slot not in used:
                if group.inputs.bit_count() > 1:
                    peaks.append(tuple(v.ref for v in group.peaks))
                used.add(slot)
            group.append(node)
        return tuple((k, g.root()) for k, g in zip(unique, all_groups, strict=True)), Closing(opening, plan, tuple(peaks))

    def lookup(self, key):
        if self.index is not None:
            group = self.index.inner.groups.get(key)
            return self.index.lookup(key), (group.root(),) if group else ()
        opening = self.old_literal() if possible(self.p, self.state, key) else None
        return opening, tuple(n for k, n in self.plain if k == key)
