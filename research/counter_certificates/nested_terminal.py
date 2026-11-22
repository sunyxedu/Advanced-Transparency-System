"""Append nested history roots to a counted, height-checked MMB at a terminal key."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from linear_belt import Manager
import nested_postings as hist
from packed_digit_runs import require
from rfc_typed_belt import MAX_STEP_PIECES, common, program
from vindex_history import digest


@dataclass(frozen=True, slots=True)
class Item:
    inputs: int
    height: int
    ref: hist.Ref
    root: bytes

    def encode(self):
        require(type(self.inputs) is int and 1 <= self.inputs < 1 << 64 and type(self.height) is int
                and 0 <= self.height <= 4*self.inputs.bit_length() and digest(self.root),
                "invalid terminal height or count")
        return pack(">QI", self.inputs, self.height)+self.ref.encode()+self.root


def one(ref):
    return Item(1, 0, ref, sha256(b"NPEND001"+ref.encode()).digest())


def parent(left, right):
    root = sha256(b"NPEND002"+left.encode()+right.encode()).digest()
    out = Item(left.inputs+right.inputs, max(left.height, right.height)+1, hist.join(left.ref, right.ref), root)
    out.encode()
    return out


class Frontier(Manager):
    """Compute the archive's current typed root with only the live belt peaks, regions and pair stack."""
    class Domain:
        empty=None
        join=staticmethod(parent)

    def __init__(self):
        super().__init__(self.Domain,False,(1<<64)-1)

    def append_leaf(self, ref):
        require(type(ref) is hist.Ref,"invalid terminal group reference")
        self._append_value(one(ref))
        return self.root


def close(parts, ops):
    require(type(ops) is bytes and len(ops) == max(0, 2*len(parts)-1), "invalid terminal merge length")
    stack, pos = [], 0
    for op in ops:
        if op == 0:
            require(pos < len(parts), "terminal piece overflow")
            stack.append(parts[pos])
            pos += 1
        else:
            require(op == 1 and len(stack) >= 2, "invalid terminal merge")
            right = stack.pop()
            stack.append(parent(stack.pop(), right))
    require(pos == len(parts) and len(stack) == int(bool(parts)), "unfinished terminal merge")
    return stack[0] if parts else None


@dataclass(frozen=True, slots=True)
class Update:
    prior: tuple
    old: bytes
    new: bytes


def advance(ref, proof):
    require(type(proof) is Update and type(proof.prior) is tuple and len(proof.prior) < MAX_STEP_PIECES
            and all(type(p) is Item for p in proof.prior), "invalid terminal common cut")
    old = close(proof.prior, proof.old)
    new = close((*proof.prior, one(ref)), proof.new)
    require(new.inputs == (old.inputs if old else 0)+1, "wrong new terminal length")
    return old, new


def append(old, ref, proof):
    prior, new = advance(ref,proof)
    require(old == prior, "wrong old terminal history")
    return new


@dataclass(frozen=True, slots=True)
class Part:
    start: int
    item: Item
    history: hist.Node
    left: object = None
    right: object = None

    @property
    def stop(self):
        return self.start+self.item.inputs


class Archive:
    empty = bytes(32)

    def __init__(self):
        self.nodes = [None]
        self.manager = Manager(self, False, (1 << 64)-1)

    def put(self, node):
        index = len(self.nodes)
        self.nodes.append(node)
        return index.to_bytes(32, "big")

    def get(self, handle):
        return self.nodes[int.from_bytes(handle, "big")]

    def join(self, a, b):
        left, right = self.get(a), self.get(b)
        require(left.stop == right.start, "unordered native terminal merge")
        item = parent(left.item, right.item)
        body = hist.Node(item.ref, children=(left.history, right.history))
        return self.put(Part(left.start, item, body, left, right))

    @property
    def top(self):
        return self.get(self.manager.root)

    def add(self, child):
        old = self.top
        new_input = Part(self.manager.count, one(child.ref), child)
        self.manager.append_leaf(self.put(new_input))
        new = self.top
        cut = common(old, new)
        require(len(cut) <= MAX_STEP_PIECES and cut[-1] == new_input, "terminal cut size")
        return Update(tuple(v.item for v in cut[:-1]), program(old, cut[:-1]), program(new, cut))
