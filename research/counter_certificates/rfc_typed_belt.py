"""Typed MMB common cuts whose perfect subtrees retain their original SHA digests."""

from dataclasses import dataclass
from enum import Enum
from hashlib import sha256
from struct import pack

from ct_cold_disclosure import TreeHash
from linear_belt import Manager
from packed_digit_runs import require
from rfc_catalog_argument import CatalogHash, digest32

MAX_COUNT = (1 << 31) - 1
MAX_STEP_PIECES = 32


class Stream(Enum):
    RAW = (TreeHash, b'\x29', b'\x2a')
    POSTING = (CatalogHash, b'\x2b', b'\x2c')
    PAYLOAD = (TreeHash, b'\x75', b'\x76')

    def __init__(self, tree, bag_tag, root_tag):
        self.tree, self.bag_tag, self.root_tag = tree, bag_tag, root_tag


@dataclass(frozen=True, slots=True)
class Item:
    count: int
    perfect: bool
    digest: bytes

    def encoding(self):
        require(type(self.count) is int and 0 < self.count <= MAX_COUNT
                and type(self.perfect) is bool and digest32(self.digest), 'typed cut object')
        require((self.perfect and self.count.bit_count() == 1) or
                (not self.perfect and self.count >= 3), 'impossible subtree kind')
        return pack('>I', 2*self.count + int(not self.perfect)) + self.digest


def joined(stream, left, right):
    size = left.count + right.count
    require(size <= MAX_COUNT, 'typed parent count')
    if left.perfect and right.perfect and left.count == right.count:
        return Item(size, True, stream.tree.join(left.digest, right.digest))
    return Item(size, False, sha256(stream.bag_tag + left.encoding() + right.encoding()).digest())


def commitment(stream, item):
    return sha256(stream.root_tag + (bytes(36) if item is None else item.encoding())).digest()


def close(stream, pieces, program):
    n = len(pieces)
    require(type(program) is bytes and len(program) == max(0, 2*n-1), 'closing program length')
    pending, cursor = [], 0
    for op in program:
        if op == 0:
            require(cursor < n and type(pieces[cursor]) is Item, 'closing push')
            pieces[cursor].encoding()
            pending.append(pieces[cursor])
            cursor += 1
        else:
            require(op == 1 and len(pending) >= 2, 'closing join')
            right, left = pending.pop(), pending.pop()
            pending.append(joined(stream, left, right))
    require(cursor == n and len(pending) == int(n > 0), 'unfinished closing program')
    return pending[0] if pending else None


@dataclass(frozen=True)
class Increment:
    prior: tuple
    old_program: bytes
    new_program: bytes


def verify_increment(stream, count, root, leaf, proof):
    require(type(stream) is Stream and type(count) is int and 0 <= count < MAX_COUNT
            and digest32(root) and digest32(leaf) and type(proof) is Increment, 'append endpoints')
    require(type(proof.prior) is tuple and len(proof.prior) < MAX_STEP_PIECES, 'increment cap')
    old = close(stream, proof.prior, proof.old_program)
    require((old.count if old else 0) == count and commitment(stream, old) == root, 'old typed root')
    new = close(stream, (*proof.prior, Item(1, True, leaf)), proof.new_program)
    require(new.count == count+1, 'new typed count')
    return commitment(stream, new)


@dataclass(frozen=True)
class Bridge:
    pieces: tuple
    program: bytes


def original_root(stream, count, root, bridge):
    require(type(stream) is Stream and type(count) is int and 0 <= count <= MAX_COUNT
            and digest32(root) and type(bridge) is Bridge and type(bridge.pieces) is tuple
            and len(bridge.pieces) <= 2*count.bit_length(), 'original root bridge')
    top = close(stream, bridge.pieces, bridge.program)
    require((top.count if top else 0) == count and commitment(stream, top) == root,
            'typed bridge root')
    peaks, offset = [], 0
    for item in bridge.pieces:
        require(item.perfect and offset % item.count == 0, 'unaligned or bagged source block')
        offset += item.count
        while peaks and peaks[-1].count == item.count:
            item = joined(stream, peaks.pop(), item)
        peaks.append(item)
    if not peaks:
        return stream.tree.empty
    out = peaks.pop().digest
    for peak in reversed(peaks):
        out = stream.tree.join(peak.digest, out)
    return out


@dataclass(frozen=True, slots=True, eq=False)
class Node:
    start: int
    item: Item
    left: object = None
    right: object = None

    @property
    def stop(self):
        return self.start + self.item.count

    @property
    def digest(self):
        return self.item.digest


def same(a, b):
    return a.start == b.start and a.item == b.item


def common(old, new):
    if old is None:
        return [new]
    left, right, shared = [old], [new], []
    while left:
        a, b = left[-1], right[-1]
        require(a.start == b.start, 'common cut starts')
        if same(a, b):
            left.pop()
            shared.append(right.pop())
        else:
            side = right if a.stop < b.stop else left
            node = side.pop()
            require(node.left is not None, 'missing common chronological subtree')
            side.extend((node.right, node.left))
    return shared + list(reversed(right))


def program(root, cut):
    if root is None:
        require(not cut, 'unexpected cut of empty root')
        return b''
    ops, i = bytearray(), 0

    def visit(node):
        nonlocal i
        if i < len(cut) and same(node, cut[i]):
            ops.append(0)
            i += 1
        else:
            require(node.left is not None, 'unreachable chronological cut')
            visit(node.left)
            visit(node.right)
            ops.append(1)

    visit(root)
    require(i == len(cut), 'unconsumed chronological cut')
    return bytes(ops)


class TypedBelt:
    """Use the existing MMB topology with immutable handles to typed tree nodes."""

    empty = bytes(32)  # Handle zero is the empty manager sentinel.

    def __init__(self, stream):
        require(type(stream) is Stream, 'stream domain')
        self.stream = stream
        self.nodes = [None]
        self.manager = Manager(self, False, MAX_COUNT)

    def _store(self, node):
        self.nodes.append(node)
        return (len(self.nodes)-1).to_bytes(32, 'big')

    def _get(self, handle):
        return self.nodes[int.from_bytes(handle, 'big')]

    def join(self, left, right):
        a, b = self._get(left), self._get(right)
        require(a.stop == b.start, 'noncontiguous manager join')
        return self._store(Node(a.start, joined(self.stream, a.item, b.item), a, b))

    @property
    def root(self):
        node = self._get(self.manager.root)
        return commitment(self.stream, node.item if node else None)

    def append_leaf(self, leaf):
        require(digest32(leaf) and self.manager.count < MAX_COUNT, 'belt leaf or capacity')
        old = self._get(self.manager.root)
        node = Node(self.manager.count, Item(1, True, leaf))
        self.manager.append_leaf(self._store(node))
        new = self._get(self.manager.root)
        cut = common(old, new)
        require(len(cut) <= MAX_STEP_PIECES and same(cut[-1], node), 'one-step common cut')
        prior = tuple(c.item for c in cut[:-1])
        return Increment(prior, program(old, cut[:-1]), program(new, cut))

    def mountains(self):
        root = self._get(self.manager.root)
        cut, pending = [], [root] if root else []
        while pending:
            node = pending.pop()
            if node.item.perfect and node.start % node.item.count == 0:
                cut.append(node)
            else:
                require(node.left is not None, 'unaligned singleton')
                pending.extend((node.right, node.left))
        return cut

    def bridge(self):
        root = self._get(self.manager.root)
        cut = self.mountains()
        return Bridge(tuple(n.item for n in cut), program(root, cut))
