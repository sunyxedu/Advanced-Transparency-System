"""Persistent ordinal arrays with exact old-root batch overwrite proofs.

Ordinary binary Merkle multiproofs, not a new primitive. The caller supplies
the trusted old pin, exact requested changes and permitted new height.
No upper-buffer/source certification, signatures or timing claim is made.
"""

from collections import Counter
from dataclasses import dataclass, field
from hashlib import shake_256


def natural(value):
    return type(value) is int and value >= 0


@dataclass(frozen=True)
class Profile:
    context: bytes
    height: int
    bits: int = 32
    digest_bytes: int = 32
    empty: tuple = field(init=False, repr=False)

    def __post_init__(self):
        assert type(self.context) is bytes and len(self.context) == 32
        assert type(self.bits) is int and 8 <= self.bits <= 56
        assert natural(self.height) and self.height < self.bits
        assert type(self.digest_bytes) is int and self.digest_bytes in (16, 32, 64)
        roots = [self.leaf(None)]
        for height in range(1, self.height+1):
            roots.append(self.branch(height, roots[-1], roots[-1]))
        object.__setattr__(self, 'empty', tuple(roots))

    @property
    def limit(self):
        return (1 << self.bits)-1

    def value(self, row):
        return row is None or natural(row) and row < self.limit

    def hash(self, tag, body, work=None):
        encoded = (b'ats/ordinal-merkle-block/v1\0'+self.context+
                   bytes((self.bits, self.digest_bytes))+tag+body)
        if work is not None:
            work['hash_calls'] += 1
            work['hash_input_bytes'] += len(encoded)
        return shake_256(encoded).digest(self.digest_bytes)

    def leaf(self, row, work=None):
        assert self.value(row)
        value = 0 if row is None else row+1
        return self.hash(b'L', value.to_bytes((self.bits+7)//8, 'big'), work)

    def branch(self, height, left, right, work=None):
        assert natural(height) and 1 <= height <= self.height
        assert all(type(x) is bytes and len(x) == self.digest_bytes for x in (left, right))
        return self.hash(b'N', bytes((height,))+left+right, work)


@dataclass(frozen=True)
class Pin:
    height: int
    root: bytes


def checked(p, pin):
    assert type(pin) is Pin and natural(pin.height) and pin.height <= p.height
    assert type(pin.root) is bytes and len(pin.root) == p.digest_bytes


def positions_checked(p, height, positions):
    assert natural(height) and height <= p.height and type(positions) is tuple
    assert 1 <= len(positions) <= 1 << height
    previous = -1
    for position in positions:
        assert natural(position) and previous < position < 1 << height
        previous = position


def normalized(p, height, updates):
    assert type(updates) is tuple and updates
    assert all(type(x) is tuple and len(x) == 2 for x in updates)
    assert all(natural(k) and natural(v) and p.value(v) for k, v in updates)
    result = tuple(sorted(updates))
    positions_checked(p, height, tuple(k for k, v in result))
    return result


def grow_root(p, before, height, work=None):
    checked(p, before)
    assert natural(height) and before.height <= height <= p.height
    root = before.root
    for level in range(before.height+1, height+1):
        root = p.branch(level, root, p.empty[level-1], work)
    return root


@dataclass(frozen=True)
class Witness:
    height: int
    positions: tuple
    values: tuple
    frontier: tuple


def fold(p, height, positions, witness, replacements=None, work=None):
    positions_checked(p, height, positions)
    assert type(witness) is Witness and type(witness.height) is int
    assert (witness.height, witness.positions) == (height, positions)
    positions_checked(p, height, witness.positions)
    assert type(witness.values) is tuple and len(witness.values) == len(positions)
    assert all(p.value(v) for v in witness.values)
    assert type(witness.frontier) is tuple and len(witness.frontier) <= len(positions)*(height+1)
    assert all(type(x) is bytes and len(x) == p.digest_bytes for x in witness.frontier)
    if replacements is not None:
        assert type(replacements) is tuple and len(replacements) == len(positions)
        assert all(natural(v) and p.value(v) for v in replacements)
    cursor = 0

    def visit(lo, level, start, end):
        nonlocal cursor
        if work is not None:
            work['topology_nodes'] += 1
        if start == end:
            assert cursor < len(witness.frontier)
            value = witness.frontier[cursor]
            cursor += 1
            return value, value
        if level == 0:
            assert end == start+1 and positions[start] == lo
            old = p.leaf(witness.values[start], work)
            new = old if replacements is None else p.leaf(replacements[start], work)
            return old, new
        middle, split = lo+(1 << (level-1)), start
        while split < end and positions[split] < middle:
            split += 1
            if work is not None:
                work['partition_steps'] += 1
        left = visit(lo, level-1, start, split)
        right = visit(middle, level-1, split, end)
        old = p.branch(level, left[0], right[0], work)
        new = old if replacements is None else p.branch(level, left[1], right[1], work)
        return old, new

    result = visit(0, height, 0, len(positions))
    assert cursor == len(witness.frontier)
    return result


def read(p, pin, positions, witness, work=None):
    try:
        checked(p, pin)
        old, _ = fold(p, pin.height, positions, witness, work=work)
        assert old == pin.root
        return True, witness.values
    except (AssertionError, AttributeError, IndexError, TypeError, ValueError, OverflowError):
        return False, None


def compute(p, before, height, updates, witness, work=None):
    """Raises on invalid evidence; contains no accepted-state mutation."""
    ordered = normalized(p, height, updates)
    positions = tuple(k for k, v in ordered)
    old, new = fold(p, height, positions, witness, tuple(v for k, v in ordered), work)
    assert old == grow_root(p, before, height, work)
    return Pin(height, new)


@dataclass(frozen=True)
class Update:
    before: Pin
    after: Pin
    witness: Witness


def verify(p, before, height, updates, packet, work=None):
    try:
        assert type(packet) is Update and packet.before == before
        checked(p, packet.before)
        checked(p, packet.after)
        after = compute(p, before, height, updates, packet.witness, work)
        return after == packet.after
    except (AssertionError, AttributeError, IndexError, TypeError, ValueError, OverflowError):
        return False


@dataclass(frozen=True)
class Node:
    hashed: bytes
    left: object = None
    right: object = None
    value: object = None


class Store:
    def __init__(self, profile, height=0):
        assert natural(height) and height <= profile.height
        self.p, self.tree, self.detached, self.work = profile, None, False, Counter()
        self.pin = Pin(height, profile.empty[height])
        self.versions = [(self.pin, None)]

    def digest(self, node, height):
        return self.p.empty[height] if node is None else node.hashed

    def branch(self, height, left, right):
        self.work['allocated_nodes'] += 1
        self.work['allocated_branches'] += 1
        return Node(self.p.branch(height, self.digest(left, height-1), self.digest(right, height-1), self.work),
                    left, right)

    def leaf(self, row):
        self.work['allocated_nodes'] += 1
        self.work['allocated_leaves'] += 1
        return Node(self.p.leaf(row, self.work), value=row)

    def expanded(self, height):
        assert not self.detached and natural(height) and self.pin.height <= height <= self.p.height
        node = self.tree
        for level in range(self.pin.height+1, height+1):
            node = self.branch(level, node, None)
        return node

    def traverse(self, node, height, positions, replacements=None, work=None):
        positions_checked(self.p, height, positions)
        values, frontier = [], []

        def visit(current, lo, level, start, end):
            if work is not None:
                work['topology_nodes'] += 1
            if start == end:
                frontier.append(self.digest(current, level))
                return current
            if level == 0:
                assert end == start+1 and positions[start] == lo
                values.append(None if current is None else current.value)
                return current if replacements is None else self.leaf(replacements[start])
            middle, split = lo+(1 << (level-1)), start
            while split < end and positions[split] < middle:
                split += 1
                if work is not None:
                    work['partition_steps'] += 1
            left = visit(None if current is None else current.left, lo, level-1, start, split)
            right = visit(None if current is None else current.right, middle, level-1, split, end)
            return current if replacements is None else self.branch(level, left, right)

        result = visit(node, 0, height, 0, len(positions))
        return result, Witness(height, positions, tuple(values), tuple(frontier))

    def update(self, updates, height=None):
        height = self.pin.height if height is None else height
        ordered = normalized(self.p, height, updates)
        before, expanded = self.pin, self.expanded(height)
        node, proof = self.traverse(expanded, height, tuple(k for k, v in ordered),
                                    tuple(v for k, v in ordered), self.work)
        self.tree, self.pin = node, Pin(height, node.hashed)
        self.versions.append((self.pin, node))
        return Update(before, self.pin, proof)

    def opening(self, version, positions, work=None):
        pin, node = self.versions[version]
        return self.traverse(node, pin.height, positions, work=work)[1]

    def detach(self):
        self.tree, self.detached = None, True
