"""Sparse date/shard publication of reversible stable-slot histories over source-confirmed chronological rows."""

from dataclasses import dataclass
from hashlib import sha256

import birth_predecessors as ordered
import external_prefix_caps as caps
import nested_postings as posting
import nested_terminal as terminal
from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from versioned_slot_log import item_read, ref_read
from vindex_history import digest


def hashed(tag, value):
    return sha256(tag + caps.encode(value)).digest()


def omega(key):
    require(key is None or type(key) is int and 0 <= key < 1 << 256, "invalid full key")
    return None if key is None else key.to_bytes(32, "big")


def value(wire):
    require(wire is None or digest(wire), "invalid routed key")
    return None if wire is None else int.from_bytes(wire, "big")


def history_packet(top, lo, hi, last):
    roots = [top.history] if top else []
    tape = posting.prove(roots, lo, hi, last)
    return [item if type(item) is bytes else [v.encode() for v in item] for item in tape]


def history_read(wire_item, lo, hi, last, wire):
    item = item_read(wire_item) if wire_item is not None else None
    refs = (item.ref,) if item else ()
    require(type(wire) is list, "missing history proof")
    tape = tuple(v if type(v) is bytes else tuple(map(ref_read, v)) for v in wire)
    return posting.read(refs, lo, hi, last, tape)


def leaf_query(row, names, key, at, lo, hi, last):
    if row.key == key:
        return [history_packet(row.post, lo, hi, last), None]
    proof = history_packet(row.gaps, 0, at + 1, True)
    chosen, = history_read(row.gaps.item.encode(), 0, at + 1, True, proof)
    return [proof, names[chosen[1]]]


def read_slot(width, row, key, at, lo, hi, last, tape, successor):
    require(type(key) is int and 0 <= key < 1 << 256 and type(last) is bool and 0 <= lo <= hi <= at,
            "invalid query coordinates")
    index, name, birth, post, gaps = row
    who = value(name)
    require(type(index) is int and 0 <= index < width and type(birth) is int and 0 <= birth <= at
            and (index == 0) == (who is None) == (post is None) == (birth == 0),
            "wrong key birth or sentinel")
    if who == key:
        require(successor is None, "unused gap data")
        return history_read(post, lo, hi, last, tape)
    require(who is None or who < key, "not a preceding key")
    above = value(successor)
    require(above is None or key < above, "key outside authenticated gap")
    chosen = history_read(gaps, 0, at + 1, True, tape)
    require(len(chosen) == 1 and chosen[0][1] == hashed(b"TSHsucc1", successor),
            "wrong historical successor")
    return ()


@dataclass(frozen=True, slots=True)
class Slot:
    index: int
    key: int | None
    born: int
    post: object
    gaps: object

    def wire(self):
        return [self.index, omega(self.key), self.born,
                self.post.item.encode() if self.post else None, self.gaps.item.encode()]


@dataclass(frozen=True, slots=True)
class Branch:
    root: bytes
    left: object = None
    right: object = None
    row: object = None


@dataclass(frozen=True, slots=True)
class Pin:
    context: bytes
    width: int
    shards: int
    licences: int
    root: bytes


class Catalogue:
    def __init__(self, width, shards, context):
        require(digest(context) and 1 <= shards <= width and width & (width - 1) == 0
                and shards & (shards - 1) == 0, "invalid shard profile")
        self.width, self.shards, self.context = width, shards, context
        self.post, self.gaps = {}, {}
        self.next = {None: None}
        self.slot, self.born = {None: 0}, {None: 0}
        self.by_name = None
        self.body_by_gap = {hashed(b"TSHsucc1", None): None}
        self.gaps[None] = terminal.Archive()
        self.gaps[None].add(posting.Node.single(0, hashed(b"TSHsucc1", None)))
        self.dirty = {None}
        self.levels = {1: Branch(hashed(b"TSHnil01", []))}
        size = 1
        while size < width // shards:
            child = self.levels[size]
            size *= 2
            self.levels[size] = self._child(child, child)
        self.live = {}
        self.snapshots, self.bodies, self.ledger_heads = {}, [], {}
        self.ledger = terminal.Archive()
        self.joins = self.slot_hashes = 0
        self.cut = 0

    @staticmethod
    def _child(left, right):
        return Branch(sha256(b"TSHfork1" + left.root + right.root).digest(), left, right)

    def ingest(self, pos, rawhash, keys):
        require(pos == self.cut and digest(rawhash) and list(keys) == sorted(set(keys)), "invalid normalized row")
        after = pos + 1
        changed_gaps = set()
        for key in keys:
            require(type(key) is int and 0 <= key < 1 << 256, "invalid key")
            if key not in self.slot:
                require(len(self.slot) < self.width, "stable slot capacity exhausted")
                pred = ordered.at(self.by_name, key, after)
                self.next[key], self.next[pred] = self.next[pred], key
                self.by_name = ordered.insert(self.by_name, key, after)
                self.slot[key], self.born[key] = len(self.slot), after
                self.post[key], self.gaps[key] = terminal.Archive(), terminal.Archive()
                changed_gaps.update((key, pred))
            self.post[key].add(posting.Node.single(pos, rawhash))
            self.dirty.add(key)
        for key in changed_gaps:
            successor = omega(self.next[key])
            h = hashed(b"TSHsucc1", successor)
            self.body_by_gap[h] = successor
            self.gaps[key].add(posting.Node.single(after, h))
        self.dirty.update(changed_gaps)
        self.cut = after

    def publish(self, date):
        require(not self.snapshots or date > next(reversed(self.snapshots)), "repeated/out-of-order publication")
        changed = {}
        for key in self.dirty:
            index = self.slot[key]
            head = self.post[key].top if key is not None else None
            row = Slot(index, key, self.born[key], head, self.gaps[key].top)
            changed[self.width + index] = Branch(hashed(b"TSHslot1", row.wire()), row=row)
        self.slot_hashes += len(changed)
        size = 1
        while size < self.width // self.shards:
            self.live.update(changed)
            parents = {v // 2 for v in changed}
            changed = {v: self._child(self.live.get(2 * v, self.levels[size]),
                                      self.live.get(2 * v + 1, self.levels[size])) for v in parents}
            self.joins += len(changed)
            size *= 2
        self.live.update(changed)
        roots = [self.live.get(v, self.levels[size]) for v in range(self.shards, 2 * self.shards)]
        start = len(self.bodies)
        self.snapshots[date] = (self.cut, start, roots)
        for shard, root in enumerate(roots):
            body = caps.encode([b"TSHlic01", self.context, self.width, self.shards,
                                date, self.cut, shard, root.root])
            self.ledger.add(posting.Node.single(len(self.bodies), TreeHash.leaf(body)))
            self.bodies.append(body)
        self.ledger_heads[date] = self.ledger.top
        self.dirty.clear()

    def seal(self, date):
        item = self.ledger_heads[date].item
        return Pin(self.context, self.width, self.shards, item.inputs, item.encode())

    def prove(self, date, key, at, lo, hi, last, *, held_date=None):
        size, start, roots = self.snapshots[date]
        require(0 <= lo <= hi <= at <= size, "invalid covered prefix")
        pred = ordered.at(self.by_name, key, at)
        index = self.slot[pred]
        width = self.width // self.shards
        shard, local = divmod(index, width)
        node = roots[shard]
        side = []
        while width > 1:
            width //= 2
            right = bool(local & width)
            side.append(node.left.root if right else node.right.root)
            node = node.right if right else node.left
        row = node.row
        require(row is not None and row.key == pred, "wrong stable locator")
        lease = start + shard
        head = self.ledger_heads[date if held_date is None else held_date]
        header = [lease, self.bodies[lease], history_packet(head, lease, lease + 1, False), row.wire(), side]
        return [header, *leaf_query(row, self.body_by_gap, key, at, lo, hi, last)]


def read(pin, date, snapshot_size, key, at, lo, hi, last, wire):
    require(0 <= lo <= hi <= at <= snapshot_size and type(last) is bool, "invalid old interval")
    omega(key)
    require(key is not None, "the sentinel is not a query key")
    header, tape, successor = wire
    lease, raw, path, row, side = header
    require(type(lease) is int and 0 <= lease < pin.licences
            and history_read(pin.root, lease, lease + 1, False, path) == ((lease, TreeHash.leaf(raw)),),
            "unbound dated licence")
    index = row[0]
    require(type(index) is int and 0 <= index < pin.width, "incorrect stable slot")
    width = pin.width // pin.shards
    shard, local = divmod(index, width)
    require(len(side) == width.bit_length() - 1 and all(map(digest, side)), "wrong shard path")
    result = hashed(b"TSHslot1", row)
    for h in reversed(side):
        result = sha256(b"TSHfork1" + (h + result if local & 1 else result + h)).digest()
        local //= 2
    require(raw == caps.encode([b"TSHlic01", pin.context, pin.width, pin.shards, date, snapshot_size,
                                shard, result]), "wrong dated subroot")
    return read_slot(pin.width, row, key, at, lo, hi, last, tape, successor)
