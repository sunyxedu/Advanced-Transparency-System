"""Authenticated byte/row mass and saved covers of complete interval proofs.

The backend is explicit. The ordinary relation verifier below reads the full
witness; it is neither a succinct argument nor a production byte codec.
"""

from dataclasses import dataclass

from .buffered_anchors import Checkpoint as NetCheckpoint, Wire
from .counted_history import Row, digest, empty_root, leaf_hash, require
from .semantic_batches import Checkpoint
from .streamed_semantic_rows import verify


@dataclass(frozen=True)
class State:
    checkpoint: Checkpoint
    raw_bytes: int

    def __post_init__(self):
        cp = self.checkpoint
        require(type(cp) is Checkpoint and type(cp.net) is NetCheckpoint, 'mass state shape')
        net = cp.net
        require(net.handle is None and type(cp.context) is str, 'public mass state')
        require(all(type(x) is int for x in (self.raw_bytes, cp.raw_count, net.cut,
                    net.slots, net.capacity, net.width, net.batch)), 'mass integer fields')
        require(self.raw_bytes >= 0 and cp.raw_count >= 0 and net.cut >= 1
                and 1 <= net.slots <= net.capacity and net.width >= 4 and net.batch > 0
                and net.capacity & (net.capacity - 1) == 0
                and net.cut.bit_length() <= net.width, 'mass field ranges')
        require(all(type(x) is str and len(x) == 64 and
                    all(c in '0123456789abcdef' for c in x)
                    for x in (cp.raw_root, cp.row_root, net.root)), 'mass digest fields')

    @property
    def mass(self):
        return self.raw_bytes + self.checkpoint.net.cut

    def pin(self):
        cp, net = self.checkpoint, self.checkpoint.net
        return digest(cp.context, 'certified-mass-state-v1', cp.raw_count, cp.raw_root,
                      cp.row_root, (net.cut, net.slots, net.capacity, net.width,
                                    net.batch, net.root), self.raw_bytes)


def check_genesis(state):
    require(type(state) is State, 'genesis shape')
    cp, net = state.checkpoint, state.checkpoint.net
    row = Row(0, 'genesis', 0, -2, 0, None, -1, 0, '', '', '')
    body = Wire(net.width, net.batch, 0, 0, 0, (), ())
    require(state.raw_bytes == cp.raw_count == 0 and net.cut == net.slots == net.capacity == 1
            and net.root == body.root() and cp.raw_root == empty_root(cp.context, 'raw')
            and cp.row_root == leaf_hash(cp.context, 'row', row), 'noncanonical mass genesis')


def check_step(old, new):
    require(type(old) is State and type(new) is State, 'mass endpoint shape')
    a, b = old.checkpoint, new.checkpoint
    require((a.context, a.net.width, a.net.batch) == (b.context, b.net.width, b.net.batch),
            'mass context/profile')
    require(new.raw_bytes >= old.raw_bytes and b.net.cut >= a.net.cut
            and b.raw_count >= a.raw_count, 'decreasing mass state')
    if b.raw_count == a.raw_count:
        require(old == new, 'changed empty state')
    else:
        require(b.net.cut > a.net.cut, 'missing raw marker rows')


def verify_interval(old, new, records, packet):
    """Full one-pass relation, including the exact raw-byte counter."""
    check_step(old, new)
    total = 0

    def counted():
        nonlocal total
        for raw in records:
            require(type(raw) is bytes, 'mass raw framing')
            total += len(raw)
            yield raw

    rows, work = verify(old.checkpoint, new.checkpoint, counted(), packet)
    require(new.raw_bytes == old.raw_bytes + total, 'incorrect raw-byte count')
    return rows, dict(work, raw_bytes=total, mass=new.mass - old.mass)


@dataclass(frozen=True)
class Piece:
    old: State
    new: State
    evidence: object


@dataclass(frozen=True)
class Plan:
    old: State
    new: State
    first: int
    last: int
    previous: int | None

    @property
    def mass(self):
        return self.new.mass - self.old.mass


@dataclass(frozen=True)
class Node:
    piece: Piece
    first: int
    last: int
    previous: int | None


class PrefixArchive:
    """Only final certificates, endpoint descriptors and persistent cover heads."""

    def __init__(self, genesis):
        check_genesis(genesis)
        self.states, self.nodes, self.heads = [genesis], [], [None]

    def plan(self, new):
        old, current = self.states[-1], self.heads[-1]
        check_step(old, new)
        first, mass = len(self.states) - 1, new.mass - old.mass
        if mass:
            while current is not None:
                child = self.nodes[current]
                weight = child.piece.new.mass - child.piece.old.mass
                if weight.bit_length() > mass.bit_length():
                    break
                first, mass, current = child.first, mass + weight, child.previous
        return Plan(self.states[first], new, first, len(self.states), current)

    def publish(self, plan, evidence, check):
        require(type(plan) is Plan and plan == self.plan(plan.new), 'stale or changed plan')
        if plan.mass:
            require(evidence is not None and check(plan.old, plan.new, evidence) is True,
                    'final interval certificate rejected')
            node = Node(Piece(plan.old, plan.new, evidence), plan.first, plan.last, plan.previous)
            self.nodes.append(node)
            head = len(self.nodes) - 1
        else:
            require(evidence is None, 'identity evidence')
            head = self.heads[-1]
        self.states.append(plan.new)
        self.heads.append(head)

    def cover(self, publication):
        require(type(publication) is int and 0 <= publication < len(self.heads),
                'cover publication range')
        out, current = [], self.heads[publication]
        while current is not None:
            node = self.nodes[current]
            out.append(node.piece)
            current = node.previous
        return tuple(reversed(out))


def verify_cover(genesis, target, pieces, check):
    check_genesis(genesis)
    check_step(genesis, target)
    require(type(pieces) is tuple and len(pieces) <= target.mass.bit_length(), 'cover framing')
    current, previous_rank = genesis, target.mass.bit_length()
    for piece in pieces:
        require(type(piece) is Piece and piece.old == current, 'cover discontinuity')
        check_step(piece.old, piece.new)
        mass = piece.new.mass - piece.old.mass
        require(mass > 0, 'empty cover interval')
        rank = mass.bit_length() - 1
        require(rank < previous_rank and piece.new.mass <= target.mass, 'cover ranks/range')
        require(check(piece.old, piece.new, piece.evidence) is True, 'cover certificate rejected')
        current, previous_rank = piece.new, rank
    require(current == target, 'incomplete cover')
    return len(pieces)
