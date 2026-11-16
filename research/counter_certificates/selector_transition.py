"""Exact local selector-page transitions from an already validated old root.

The page uses prior-art skew lists. This is a diagnostic component for a
cached auditor, not the cached radix tree, raw-source audit, or a signer.
Rollovers disclose and rebuild a whole bounded page; their cost is amortized.
"""

from dataclasses import dataclass
import struct

from check_skew_page_authentication import (
    Cell, HashLedger, NIL, PositionProof, SkewArchive, Tree, digest, uints, verify_position,
)


LIMIT = 1 << 64
ZERO = b'\0'*32


def word(value):
    return type(value) is int and 0 <= value < LIMIT


def hash_value(value):
    return type(value) is bytes and len(value) == 32


@dataclass(frozen=True)
class Profile:
    context: bytes
    capacity: int

    def __post_init__(self):
        assert hash_value(self.context)
        assert type(self.capacity) is int and self.capacity in (1, 2, 4, 8, 16)

    @property
    def bits(self):
        return (2*self.capacity-1).bit_length()

    def replace(self, selectors, slot, ordinal):
        mask = (2*self.capacity-1) << (slot*self.bits)
        return (selectors & ~mask) | (ordinal << (slot*self.bits))

    def initial_selectors(self):
        return sum(slot << (slot*self.bits) for slot in range(self.capacity))


@dataclass(frozen=True)
class Entry:
    context: bytes
    node: int
    page: int
    ordinal: int
    slot: int
    value: bytes

    def encode(self):
        return (b'audited-selector-digest-entry\0'+self.context+
                uints(self.node, self.page, self.ordinal, self.slot)+self.value)


@dataclass(frozen=True)
class Header:
    context: bytes
    node: int
    page: int
    capacity: int
    prefix: int
    root: bytes
    selectors: int

    def encode(self):
        return (self.context+uints(self.node, self.page, self.capacity, self.prefix)+
                self.root+self.selectors.to_bytes(32, 'big'))

    def commitment(self):
        return digest(b'audited-selector-header', self.encode())

    def selected(self, slot):
        bits = (2*self.capacity-1).bit_length()
        return (self.selectors >> (slot*bits)) & (2*self.capacity-1)


@dataclass(frozen=True)
class Proof:
    old: Header
    entry: object = None
    position: object = None
    top: tuple = ()
    rollover_entries: tuple = ()

    def body_bytes(self):
        total = len(self.old.encode())
        if self.entry is not None:
            total += len(self.entry.encode())
        if self.position is not None:
            total += sum(map(len, self.position.lists+self.position.trees))
        return total+sum(map(len, self.top))+sum(len(e.encode()) for e in self.rollover_entries)


def valid_header(profile, node, expected, header):
    assert type(header) is Header and hash_value(expected)
    assert word(node) and header.node == node and word(header.node) and word(header.page)
    assert hash_value(header.context) and header.context == profile.context and type(header.capacity) is int
    assert header.capacity == profile.capacity and hash_value(header.root)
    assert type(header.prefix) is int and profile.capacity <= header.prefix <= 2*profile.capacity
    assert type(header.selectors) is int and 0 <= header.selectors < 1 << (profile.capacity*profile.bits)
    assert header.commitment() == expected


def valid_entry(profile, header, entry):
    assert type(entry) is Entry and hash_value(entry.context) and entry.context == profile.context
    assert all(word(x) for x in (entry.node, entry.page, entry.ordinal, entry.slot))
    assert (entry.node, entry.page) == (header.node, header.page)
    assert entry.ordinal < header.prefix and entry.slot < profile.capacity and hash_value(entry.value)


def decode_top(root, prefix, bodies):
    assert type(bodies) is tuple and 1 <= len(bodies) <= 2
    remaining, expected, decoded = prefix, root, []
    for body in bodies:
        assert type(body) is bytes and len(body) == 72
        assert digest(b'list', body) == expected
        size = struct.unpack('>Q', body[:8])[0]
        assert 0 < size <= remaining and (size+1) & size == 0
        remaining -= size
        expected = body[40:72]
        assert (remaining == 0) == (expected == NIL)
        decoded.append((size, body[8:40], expected))
    assert len(decoded) == 2 or decoded[0][2] == NIL
    return decoded


def base(profile, node, page, values, ledger):
    assert word(node) and word(page)
    assert len(values) == profile.capacity and all(hash_value(v) for v in values)
    archive = SkewArchive(ledger)
    for slot, value in enumerate(values):
        root = archive.append(Entry(profile.context, node, page, slot, slot, value))
    header = Header(profile.context, node, page, profile.capacity, profile.capacity,
                    root, profile.initial_selectors())
    return archive, header


def _transition(profile, node, expected, slot, value, proof):
    assert type(profile) is Profile and type(proof) is Proof
    assert type(slot) is int and 0 <= slot < profile.capacity and hash_value(value)
    old = proof.old
    valid_header(profile, node, expected, old)
    assert type(proof.top) is tuple and type(proof.rollover_entries) is tuple
    if old.prefix == 2*profile.capacity:
        assert proof.entry is proof.position is None and not proof.top
        assert len(proof.rollover_entries) == old.prefix and old.page+1 < LIMIT
        replay, selectors = SkewArchive(HashLedger()), 0
        values = [None]*profile.capacity
        for ordinal, entry in enumerate(proof.rollover_entries):
            valid_entry(profile, old, entry)
            assert entry.ordinal == ordinal
            assert ordinal >= profile.capacity or entry.slot == ordinal
            root = replay.append(entry)
            values[entry.slot] = entry.value
            selectors = profile.replace(selectors, entry.slot, ordinal)
        assert root == old.root and selectors == old.selectors
        previous = values[slot]
        values[slot] = value
        _, new = base(profile, node, old.page+1, values, HashLedger())
        return previous, new

    assert not proof.rollover_entries
    valid_entry(profile, old, proof.entry)
    assert (proof.entry.ordinal, proof.entry.slot) == (old.selected(slot), slot)
    assert type(proof.position) is PositionProof
    assert type(proof.position.lists) is tuple and type(proof.position.trees) is tuple
    assert len(proof.position.lists)+len(proof.position.trees) <= 2*(old.prefix+1).bit_length()+2
    assert all(type(body) is bytes for body in proof.position.lists+proof.position.trees)
    assert verify_position(old.root, old.prefix, proof.entry.ordinal, proof.entry, proof.position)
    top = decode_top(old.root, old.prefix, proof.top)
    entry = Entry(profile.context, node, old.page, old.prefix, slot, value)
    value_hash = digest(b'entry', entry.encode())
    if len(top) == 2 and top[0][0] == top[1][0]:
        size, tail = 2*top[0][0]+1, top[1][2]
        tree = digest(b'node', value_hash+top[0][1]+top[1][1])
    else:
        size, tail, tree = 1, old.root, digest(b'leaf', value_hash)
    root = digest(b'list', uints(size)+tree+tail)
    new = Header(profile.context, node, old.page, profile.capacity, old.prefix+1,
                 root, profile.replace(old.selectors, slot, old.prefix))
    return proof.entry.value, new


def transition(profile, node, expected, slot, value, proof):
    """Return the authenticated old value and uniquely computed new header."""
    try:
        return _transition(profile, node, expected, slot, value, proof)
    except (AssertionError, AttributeError, IndexError, KeyError, TypeError,
            ValueError, OverflowError, struct.error):
        return None


@dataclass(frozen=True)
class _Prepared:
    owner: object
    source: object
    before: Header
    before_root: bytes
    entry: object
    cell: object
    replacement: object
    after: Header
    root: bytes


class Writer:
    def __init__(self, profile, node, values=None):
        self.profile, self.node = profile, node
        self.ledger, self.pages, self.headers = HashLedger(), [], []
        values = (ZERO,)*profile.capacity if values is None else values
        page, header = base(profile, node, 0, values, self.ledger)
        self.pages.append(page)
        self.emit(header)

    def emit(self, header):
        commitment = self.ledger.hash(b'audited-selector-header', header.encode())
        self.headers.append(header)
        self.current, self.root = header, commitment

    def proof(self, slot):
        assert type(slot) is int and 0 <= slot < self.profile.capacity
        old, page = self.current, self.pages[-1]
        if old.prefix == 2*self.profile.capacity:
            return Proof(old, rollover_entries=tuple(page.entries))
        ordinal = old.selected(slot)
        head, top = page.heads[-1], []
        for _ in range(2):
            if head is None:
                break
            top.append(head.body)
            head = head.tail
        return Proof(old, page.entries[ordinal], page.prove(old.prefix, ordinal), tuple(top))

    def value(self, slot):
        assert type(slot) is int and 0 <= slot < self.profile.capacity
        return self.pages[-1].entries[self.current.selected(slot)].value

    def prepare(self, slot, value):
        """Stage only new nodes; a normal edit never copies the field array."""
        assert type(slot) is int and 0 <= slot < self.profile.capacity and hash_value(value)
        old, page = self.current, self.pages[-1]
        entry = cell = replacement = None
        if old.prefix == 2*self.profile.capacity:
            values = [page.entries[old.selected(i)].value for i in range(self.profile.capacity)]
            values[slot] = value
            replacement, new = base(self.profile, self.node, old.page+1, values, self.ledger)
        else:
            entry = Entry(self.profile.context, self.node, old.page, old.prefix, slot, value)
            head = page.heads[-1]
            value_hash = self.ledger.hash(b'entry', entry.encode())
            if head is not None and head.tail is not None and head.tree.size == head.tail.tree.size:
                left, right, tail = head.tree, head.tail.tree, head.tail.tail
                body = value_hash+left.hashed+right.hashed
                tree = Tree(1+left.size+right.size, self.ledger.hash(b'node', body), body, left, right)
            else:
                tree, tail = Tree(1, self.ledger.hash(b'leaf', value_hash), value_hash), head
            body = uints(tree.size)+tree.hashed+(tail.hashed if tail else NIL)
            cell = Cell(self.ledger.hash(b'list', body), body, tree, tail)
            new = Header(self.profile.context, self.node, old.page, self.profile.capacity,
                         old.prefix+1, cell.hashed, self.profile.replace(old.selectors, slot, old.prefix))
        root = self.ledger.hash(b'audited-selector-header', new.encode())
        return _Prepared(self, page, old, self.root, entry, cell, replacement, new, root)

    def commit(self, prepared, retain=True):
        assert type(prepared) is _Prepared and prepared.owner is self
        assert prepared.before is self.current and prepared.before_root == self.root
        assert prepared.source is self.pages[-1]
        assert len(prepared.source.entries) == prepared.before.prefix
        if prepared.replacement is None:
            page = prepared.source
            page.entries.append(prepared.entry)
            page.heads.append(prepared.cell)
            page.nodes += 2
        else:
            self.pages.append(prepared.replacement)
        self.headers.append(prepared.after)
        self.current, self.root = prepared.after, prepared.root
        if not retain:
            self.pages, self.headers = [self.pages[-1]], [self.current]

    def undo_token(self):
        page = self.pages[-1]
        return (self.pages, len(self.pages), self.headers, len(self.headers),
                self.current, self.root, page, len(page.entries), len(page.heads), page.nodes)

    def restore(self, token):
        pages, np, headers, nh, current, root, page, ne, nc, nodes = token
        del pages[np:]
        del headers[nh:]
        del page.entries[ne:]
        del page.heads[nc:]
        page.nodes = nodes
        self.pages, self.headers, self.current, self.root = pages, headers, current, root

    def set(self, slot, value, prove=True, retain=True):
        proof = self.proof(slot) if prove else None
        prepared = self.prepare(slot, value)
        self.commit(prepared, retain)
        return proof


class Verifier:
    """Only an accepted root; rejected packets never change that state."""
    def __init__(self, profile, node, initial_root):
        assert type(profile) is Profile and word(node) and hash_value(initial_root)
        self.profile, self.node, self.root = profile, node, initial_root
        self.accepted = 0

    def advance(self, slot, value, proof, claimed):
        result = transition(self.profile, self.node, self.root, slot, value, proof)
        if result is None or not hash_value(claimed) or result[1].commitment() != claimed:
            return None
        self.root = claimed
        self.accepted += 1
        return result[0]
