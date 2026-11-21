"""Keep the first row for each tag in place; send subsequent full keys to a smaller history directory."""

from dataclasses import dataclass, replace
from hashlib import sha256, shake_256
from secrets import SystemRandom
from struct import pack

import balanced_history as balanced
import deferred_terminal as buckets
import nested_postings as history
import local_belt_geometry as geometry
from checkpoint_routing import packed
from ct_cold_disclosure import TreeHash
from nested_buffer import step_shape
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_root
from rfc_typed_belt import Stream, TypedBelt, commitment, original_root, verify_increment
from vindex_history import digest


@dataclass(frozen=True, slots=True)
class State:
    size: int
    lanes: int
    tags: int
    first: int
    repeated: int
    tape: bytes
    directory: bytes


EMPTY = State(0, 0, 0, 0, 0, commitment(Stream.PAYLOAD, None), balanced.EMPTY)


@dataclass(frozen=True, slots=True)
class Admission:
    increment: object
    directory: object


@dataclass(frozen=True, slots=True)
class Closing:
    rows: tuple
    bridge: object


@dataclass(frozen=True, slots=True)
class Opening:
    key: int
    head: history.Ref
    bridge: object
    siblings: tuple
    directory: object


@dataclass(frozen=True, slots=True)
class FirstRow:
    key: int
    head: history.Ref
    siblings: tuple
    directory: object


def row_leaf(p, key, ref):
    return TreeHash.leaf(b"RPTINPUT" + p.word(key) + ref.encode())


def lane(p, state, key):
    layout = p.layout
    mask = layout.equal_bits(state.tags, state.lanes, p.micro_tag(key))
    if mask:
        return (mask.bit_length() - 1) // (layout.bits + 1)
    return None


def admit(p, state, key, tape, slot, directory):
    if slot is None:
        layout = p.layout
        tags = state.tags | p.micro_tag(key) << (state.lanes * (layout.bits + 1))
        first = state.first | state.size << (state.lanes * layout.rank_bits)
        return State(state.size + 1, state.lanes + 1, tags, first, state.repeated, tape, directory)
    return State(state.size + 1, state.lanes, state.tags, state.first, state.repeated | 1 << slot, tape, directory)


def first_rank(p, state, slot):
    return (state.first >> (slot * p.layout.rank_bits)) & p.layout.rank_mask


def _widths(bits, reduction):
    require(type(bits) is int and 2 <= bits < 16 and type(reduction) is int and reduction >= 2,
            "invalid recursive fanout")
    yield bits
    while bits > 5:
        bits = (bits + reduction - 1) // reduction + 1
        yield bits


def degree_salts(width, bits, reduction=2, rng=None):
    """Draw public independent multipliers for a stream fixed before setup."""
    require(type(width) is int and 2 <= width < 1 << 16, "invalid route width")
    rng = SystemRandom() if rng is None else rng
    return tuple(rng.getrandbits(width) | 1 for _ in _widths(bits, reduction))


def degree_profile(width, bits, tags, terminal_capacity=16, *, batch_repeats=False, reduction=2, salts=None, hash_seed=None,
                   polynomial_tags=None):
    """Allocate at most reduction physical ranks per smaller directory before the bounded base case."""
    widths = tuple(_widths(bits, reduction))
    require(terminal_capacity >= 16 and (salts is None or type(salts) is tuple and len(salts) == len(widths)),
            "invalid degree-sized directory configuration")
    require(hash_seed is None or salts is None and digest(hash_seed), "invalid tag oracle domains")
    require(polynomial_tags is None or (hash_seed is None and salts is None and type(polynomial_tags) is tuple
            and len(polynomial_tags) == len(widths) and all(t.width == width and t.bits == tags for t in polynomial_tags)),
            "incompatible polynomial routing labels")
    child = balanced.Profile(width, 2, 4, tags, terminal_capacity)
    implementation = BatchProfile if batch_repeats else Profile
    for j in reversed(range(len(widths))):
        child = implementation(width, widths[j], 1 << widths[j], tags, terminal_capacity, child, degree_sized=True)
        if salts is not None:
            child.layout = child.layout.salted(salts[j])
            child.domain = b"RPTSALT1" + sha256(child.domain + child.word(salts[j])).digest()
        elif hash_seed is not None:
            child.tag_domain = b"RPTTAG01" + hash_seed + pack(">HHHH",j,width,widths[j],tags)
            child.domain = b"RPTHASH1" + sha256(child.domain + child.tag_domain).digest()
        elif polynomial_tags is not None:
            child.polynomial_tag = polynomial_tags[j]
            child.domain = b"RPTPOLY1" + sha256(child.domain + child.polynomial_tag.wire()).digest()
    return child


class Profile(balanced.Profile):
    empty_buffer = EMPTY
    degree_domain = b"RPTPAGE2"
    fixed_domain = b"RPTPAGE1"

    def __init__(self, width, bits, capacity, tags, terminal_capacity, child, *, degree_sized=False):
        super().__init__(width, bits, capacity, tags, terminal_capacity)
        require(child.width == width, "different full-key widths in nested directory")
        self.child = child
        self.tag_domain = None
        self.polynomial_tag = None
        self.degree_sized = degree_sized
        domain = self.degree_domain if degree_sized else self.fixed_domain
        self.domain = domain + sha256(self.domain + child.domain).digest()

    @staticmethod
    def min_tags(capacity):
        # Aliases take the exact full-key secondary path.
        return 1

    def micro_tag(self, key):
        if self.polynomial_tag is not None:
            return self.polynomial_tag.evaluate(key)
        if self.tag_domain is None:
            return self.layout.tag(key)
        bits = self.layout.bits
        out = shake_256(self.tag_domain + self.word(key)).digest((bits+7)//8)
        return int.from_bytes(out,"big") >> ((-bits) % 8)

    @staticmethod
    def buffer_count(state):
        require(type(state) is State, "invalid repeated-key buffer")
        return state.size

    def local_bytes(self, state):
        n = self.buffer_count(state)
        require(0 <= state.lanes <= n < self.layout.capacity and digest(state.tape) and digest(state.directory),
                "invalid generation endpoints")
        if n == 0:
            require(state == EMPTY, "invalid empty generation")
        fields = (packed(state.tags, state.lanes * (self.layout.bits + 1)),
                  packed(state.first, state.lanes * self.layout.rank_bits), packed(state.repeated, state.lanes))
        return pack(">HH", n, state.lanes) + b"".join(fields) + state.tape + state.directory

    def generation_size(self, degree):
        require(type(degree) is int and 2 <= degree <= self.arity, "invalid generation fanout")
        return degree if self.degree_sized else self.layout.capacity

    def new_buffer(self, rng, degree=None):
        size = self.layout.capacity if degree is None else self.generation_size(degree)
        return Archive(self, rng, size)

    def check_increment(self, state, key, ref, increment):
        tape = verify_increment(Stream.PAYLOAD, state.size, state.tape, row_leaf(self, key, ref), increment)
        require(step_shape(increment) == self.layout.shapes[state.size], "wrong local belt topology")
        return tape

    def advance_buffer(self, state, rows, proof):
        require(type(proof) is tuple and len(rows) == len(proof) and
                state.size + len(rows) < self.layout.capacity, "invalid generation extension")
        for (key, ref), step in zip(rows, proof, strict=True):
            require(type(step) is Admission, "missing chronological admission")
            tape = self.check_increment(state, key, ref, step.increment)
            slot = lane(self, state, key)
            directory = state.directory
            if slot is None:
                require(step.directory is None, "new tag has a secondary update")
            else:
                directory = balanced.verify(self.child, directory, [(key, ref)], step.directory)
            state = admit(self, state, key, tape, slot, directory)
        return state

    def check_tape(self, state, rows, proof, degree=None):
        size = self.layout.capacity if degree is None else self.generation_size(degree)
        require(type(proof) is Closing and type(proof.rows) is tuple and len(proof.rows) == state.size and
                state.size + len(rows) == size, "wrong generation closure")
        if state.size:
            tree = Directory(TreeHash, False)
            for key, ref in proof.rows:
                tree.append_leaf(row_leaf(self, key, ref))
            require(tree.root() == original_root(Stream.PAYLOAD, state.size, state.tape, proof.bridge),
                    "old generation rows do not match the previous tape")
        else:
            require(state == EMPTY and proof.bridge is None, "invalid zero-length closure")
    def close_buffer(self,state,rows,proof,degree=None):
        self.check_tape(state,rows,proof,degree)
        return buckets.grouped_in_order(self.order_rows([*proof.rows, *rows]), history.join)

    def verify_first(self, state, slot, key, proof_key, head, siblings, bridge=None):
        rank = first_rank(self, state, slot)
        leaf = row_leaf(self,proof_key,head)
        if bridge is None:
            require(geometry.recover(self.layout.capacity,state.size,rank,leaf,siblings)==state.tape,
                    "unbound first source row")
        else:
            root = inclusion_root(state.size, rank, leaf, siblings)
            require(root == original_root(Stream.PAYLOAD,state.size,state.tape,bridge),"wrong first row")
        require(self.micro_tag(proof_key)==self.micro_tag(key),"wrong first-row tag")
        return (head,) if proof_key==key else ()

    def lookup_buffer(self, state, key, proof):
        slot = lane(self, state, key)
        if slot is None:
            require(proof is None, "unexpected absent-tag opening")
            return ()
        require(type(proof) in (Opening,FirstRow), "missing first row for tag")
        heads=self.verify_first(state,slot,key,proof.key,proof.head,proof.siblings,
                                proof.bridge if type(proof) is Opening else None)
        if state.repeated & (1 << slot):
            require(type(proof.directory) is tuple and len(proof.directory) == 2, "missing repeat directory path")
            return heads + balanced.read_heads(self.child, state.directory, key, *proof.directory)
        require(proof.directory is None, "unexpected repeat directory path")
        return heads


class Archive:
    def __init__(self, profile, rng, size):
        self.p, self.rng, self.size = profile, rng, size
        self.state, self.rows = EMPTY, []
        self.belt = TypedBelt(Stream.PAYLOAD)
        self.repeat = None

    def record(self, key, node, slot, directory):
        increment = self.belt.append_leaf(row_leaf(self.p, key, node.ref))
        self.rows.append((key, node))
        self.state = admit(self.p, self.state, key, self.belt.root, slot, directory)
        return increment

    def forward(self, rows):
        if self.repeat is None:
            self.repeat = balanced.Archive(self.p.child, self.rng)
        return self.repeat.add(rows)

    def advance(self, rows):
        require(self.state.size + len(rows) < self.size, "generation already full")
        steps = []
        for key, node in rows:
            slot = lane(self.p, self.state, key)
            step = None
            directory = self.state.directory
            if slot is not None:
                step = self.forward([(key, node)])
                directory = self.repeat.root
            inc = self.record(key, node, slot, directory)
            steps.append(Admission(inc, step))
        return tuple(steps)

    def discharge(self, rows):
        require(self.state.size + len(rows) == self.size, "incomplete generation")
        proof = Closing(tuple((key, node.ref) for key, node in self.rows), self.belt.bridge() if self.rows else None)
        return buckets.grouped_in_order(self.p.order_rows([*self.rows, *rows]), history.Node.branch), proof

    def lookup(self, key):
        slot = lane(self.p, self.state, key)
        if slot is None:
            return None, ()
        rank = first_rank(self.p, self.state, slot)
        first_key, node = self.rows[rank]
        path = geometry.point(self.belt,rank)
        live = (node,) if first_key == key else ()
        inner = None
        if self.state.repeated & (1 << slot):
            pages, terminal, rest = self.repeat.open_heads(key)
            inner = (pages, terminal)
            live += rest
        return FirstRow(first_key, node.ref, path, inner), live


@dataclass(frozen=True, slots=True)
class Batch:
    increments: tuple
    directory: object


class BatchArchive(Archive):
    def advance(self, rows):
        require(self.state.size + len(rows) < self.size and all(a[0] < b[0] for a,b in zip(rows,rows[1:])),
                "invalid ordered generation packet")
        increments, routed = [], []
        for key, node in rows:
            slot = lane(self.p, self.state, key)
            if slot is not None:
                routed.append((key, node))
            increments.append(self.record(key, node, slot, self.state.directory))
        transition = self.forward(routed) if routed else None
        if routed:
            self.state = replace(self.state, directory=self.repeat.root)
        return Batch(tuple(increments), transition)


class BatchProfile(Profile):
    degree_domain = b"RPTBTCH1"
    fixed_domain = b"RPTBTFX1"

    def new_buffer(self, rng, degree=None):
        size = self.layout.capacity if degree is None else self.generation_size(degree)
        return BatchArchive(self, rng, size)

    def advance_buffer(self, state, rows, proof):
        require(type(proof) is Batch and type(proof.increments) is tuple and len(rows) == len(proof.increments)
                and state.size + len(rows) < self.layout.capacity and all(a[0] < b[0] for a,b in zip(rows,rows[1:])),
                "invalid batch generation extension")
        routed = []
        for (key, ref), increment in zip(rows, proof.increments, strict=True):
            slot = lane(self, state, key)
            if slot is not None:
                routed.append((key, ref))
            tape = self.check_increment(state, key, ref, increment)
            state = admit(self, state, key, tape, slot, state.directory)
        directory = balanced.verify(self.child, state.directory, routed, proof.directory)
        return replace(state, directory=directory)
