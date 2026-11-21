"""Externally challenged interval commitments with an exact, full-disclosure audit adapter.

The two oracle symbols in the adapter each contain a full witness. No succinctness
or security estimate for a PCP implementation is inferred from these packets.
"""

from dataclasses import dataclass
from hashlib import sha256, shake_256
from struct import pack, unpack

import cbor2
from packed_digit_runs import require
from vindex_history import digest, uint


def frame(tag, parts):
    return tag + b"".join(pack(">Q", len(p))+p for p in parts)


def hashed(tag, *parts):
    return sha256(frame(tag, parts)).digest()


def coins(tag, *parts):
    return shake_256(frame(tag, parts)).digest(32)


def encode(value):
    return cbor2.dumps(value, canonical=True)


def decode(data):
    require(type(data) is bytes, "expected a byte string")
    value = cbor2.loads(data)
    require(encode(value) == data, "noncanonical or trailing witness encoding")
    return value


@dataclass(frozen=True, slots=True)
class Span:
    lo: int
    hi: int
    before: bytes
    after: bytes

    def wire(self):
        require(uint(self.lo) and uint(self.hi) and self.lo < self.hi
                and digest(self.before) and digest(self.after), "invalid transition span")
        return pack(">QQ", self.lo, self.hi)+self.before+self.after

    @classmethod
    def parse(cls, data):
        require(type(data) is bytes and len(data) == 80, "invalid encoded transition span")
        span = cls(*unpack(">QQ", data[:16]), data[16:48], data[48:])
        span.wire()
        return span

    def then(self, other):
        require(self.hi == other.lo and self.after == other.before, "unlinked transitions")
        return Span(self.lo, other.hi, self.before, other.after)


@dataclass(frozen=True, slots=True)
class Header:
    span: Span
    early: bytes
    middle: bytes

    def wire(self):
        require(digest(self.early) and digest(self.middle), "invalid group commitment")
        return self.span.wire()+self.early+self.middle

    @classmethod
    def parse(cls, data):
        require(type(data) is bytes and len(data) == 144, "invalid group header")
        return cls(Span.parse(data[:80]), data[80:112], data[112:])


def answer_root(kind, instance, chosen, body, sibling):
    require(type(body) is bytes and digest(sibling), "invalid oracle opening")
    leaf = hashed(b"CAPWORD1", kind, instance, bytes([chosen]), body)
    left, right = (sibling, leaf) if chosen else (leaf, sibling)
    return hashed(b"CAPPAIR1", kind, instance, left, right)


@dataclass(frozen=True, slots=True)
class FullWord:
    data: bytes
    nodes: tuple
    root: bytes

    @classmethod
    def make(cls, kind, instance, data):
        nodes = tuple(hashed(b"CAPWORD1", kind, instance, bytes([i]), data) for i in (0, 1))
        return cls(data, nodes, hashed(b"CAPPAIR1", kind, instance, *nodes))

    def open(self, chosen):
        return [self.data, self.nodes[1-chosen]]


def read_word(kind, instance, root, chosen, opening):
    require(type(opening) is list and len(opening) == 2, "missing oracle opening")
    body, sibling = opening
    require(answer_root(kind, instance, chosen, body, sibling) == root, "wrong oracle opening")
    return body


def selection(seed, index):
    return (seed[0] ^ index) & 1


def leaf_instance(context, span):
    return hashed(b"CAPLINS1", context, span.wire())


def middle_instance(context, span, early, seed):
    return hashed(b"CAPMINS1", context, span.wire(), early, seed)


def leaf_cap(context, span, root):
    require(span.hi == span.lo+1 and digest(root), "invalid atomic commitment")
    return hashed(b"CAPATOM1", context, span.wire(), root)


def merge_caps(left, right):
    a, left_root = left
    b, right_root = right
    size = a.hi-a.lo
    require(size == b.hi-b.lo and size.bit_count() == 1 and a.lo % (2*size) == 0,
            "invalid aligned group join")
    span = a.then(b)
    return span, hashed(b"CAPJOIN1", span.wire(), left_root, right_root)


def fold_complete(parts):
    require(parts and len(parts).bit_count() == 1, "incomplete atomic group")
    while len(parts) > 1:
        parts = [merge_caps(parts[i], parts[i+1]) for i in range(0, len(parts), 2)]
    return parts[0]


def cover_span(headers):
    require(0 < len(headers) <= 64, "invalid current group count")
    tip = headers[0].span.hi-headers[0].span.lo
    span = headers[0].span
    require(span.lo == 0 and tip.bit_count() == 1, "prefix must start at genesis")
    for header in headers[1:]:
        part = header.span
        size = part.hi-part.lo
        require(size.bit_count() == 1 and size < tip and part.lo % size == 0,
                "noncanonical prefix cover")
        span, tip = span.then(part), size
    return span


def public_cover(context, headers, oracle):
    """Run the challenge oracle only on public data, outside the three relations."""
    span = cover_span(headers)
    values = [[h.wire(), oracle(b"CAPLOWR1", context, h.span.wire(), h.early)] for h in headers]
    root = hashed(b"CAPLIST1", context, span.wire(), encode(values))
    seed = oracle(b"CAPCOVR1", context, span.wire(), root)
    return span, values, root, seed


@dataclass(frozen=True, slots=True)
class Atom:
    span: Span
    word: FullWord


@dataclass(frozen=True, slots=True)
class Group:
    header: Header
    word: FullWord


def check_middle(context, header, seed, answers, check_atom):
    """Deterministic verification of the leaf responses with a supplied challenge."""
    rows = decode(answers)
    require(type(rows) is list and len(rows) == header.span.hi-header.span.lo, "bad atomic count")
    parts = []
    for row in rows:
        require(type(row) is list and len(row) == 3, "bad atomic answer")
        span = Span.parse(row[0])
        root = leaf_cap(context, span, row[1])
        body = read_word(b"L", leaf_instance(context, span), row[1], selection(seed, span.lo), row[2])
        check_atom(span, body)
        parts.append((span, root))
    require(fold_complete(parts) == (header.span, header.early), "wrong ordered atomic commitment")


def check_terminal(context, span, root, seed, body, check_atom):
    """Deterministic verifier for the terminal public statement (span, root, seed)."""
    value = decode(body)
    require(type(value) is list and len(value) == 2, "bad terminal witness")
    declarations, openings = value
    require(type(declarations) is list and type(openings) is list and len(declarations) == len(openings),
            "incomplete middle declarations")
    require(hashed(b"CAPLIST1", context, span.wire(), encode(declarations)) == root, "unbound group challenges")
    headers = []
    for claim in declarations:
        require(type(claim) is list and len(claim) == 2 and digest(claim[1]), "invalid group challenge")
        headers.append(Header.parse(claim[0]))
    require(cover_span(headers) == span, "incorrect terminal span")
    for header, (_, lower), opening in zip(headers, declarations, openings, strict=True):
        public = middle_instance(context, header.span, header.early, lower)
        answers = read_word(b"M", public, header.middle, selection(seed, header.span.lo), opening)
        check_middle(context, header, lower, answers, check_atom)


def verify(context, before, atoms, packet, check_atom, *, oracle=coins):
    require(digest(context) and digest(before) and uint(atoms) and atoms > 0, "bad expected prefix")
    outer = decode(packet)
    require(type(outer) is list and len(outer) == 3 and type(outer[0]) is list
            and digest(outer[1]), "bad published prefix")
    headers = [Header.parse(data) for data in outer[0]]
    span, _, root, seed = public_cover(context, headers, oracle)
    require(span.before == before and span.hi == atoms, "wrong original prefix")
    public = hashed(b"CAPTINS1", context, span.wire(), root, seed)
    chosen = oracle(b"CAPDONE1", public, outer[1])[0] & 1
    body = read_word(b"T", public, outer[1], chosen, outer[2])
    check_terminal(context, span, root, seed, body, check_atom)
    return span.after


class Archive:
    def __init__(self, context, initial, *, oracle=coins, cache_ratio=1, restore=None):
        require(digest(context) and digest(initial), "bad prefix context")
        require(type(cache_ratio) is int and cache_ratio >= 1 and (cache_ratio == 1 or callable(restore)),
                "an evicting archive needs a replay source")
        self.context = context
        self.tip = initial
        self.count = 0
        self.oracle = oracle
        self.cache_ratio = cache_ratio
        self.restore = restore
        self.first_cached = 0
        self.cached = {}
        self.groups = []

    def _source(self, lo, keep, new):
        if lo < keep:
            restored = iter(self.restore(lo, keep))
            absent = object()
            for i in range(lo, keep):
                row = next(restored, absent)
                require(row is not absent and isinstance(row, (tuple, list)) and len(row) == 2,
                        "missing restored atomic witness")
                span, data = row
                require(type(span) is Span and span.lo == i and span.hi == i+1 and type(data) is bytes,
                        "wrong restored atom range")
                yield Atom(span, FullWord.make(b"L", leaf_instance(self.context, span), data))
            require(next(restored, absent) is absent, "extra restored atomic witness")
        for i in range(max(lo, keep), self.count):
            yield self.cached[i]
        yield new

    def append(self, after, witness):
        require(type(witness) is bytes, "invalid atomic witness")
        end = self.count+1
        span = Span(self.count, end, self.tip, after)
        new = Atom(span, FullWord.make(b"L", leaf_instance(self.context, span), witness))
        early = leaf_cap(self.context, span, new.word.root)
        cut = len(self.groups)
        while cut and self.groups[cut-1].header.span.hi-self.groups[cut-1].header.span.lo == span.hi-span.lo:
            cut -= 1
            old = self.groups[cut].header
            span, early = merge_caps((old.span, old.early), (span, early))
        seed = self.oracle(b"CAPLOWR1", self.context, span.wire(), early)
        keep = end - (end+self.cache_ratio-1)//self.cache_ratio
        rows, parts = [], []
        for atom in self._source(span.lo, keep, new):
            rows.append([atom.span.wire(), atom.word.root, atom.word.open(selection(seed, atom.span.lo))])
            parts.append((atom.span, leaf_cap(self.context, atom.span, atom.word.root)))
        require(fold_complete(parts) == (span, early), "restored data differ from the committed prefix")
        public = middle_instance(self.context, span, early, seed)
        middle = FullWord.make(b"M", public, encode(rows))
        # Publish the new cover only after all recovered commitments have matched.
        self.groups[cut:] = [Group(Header(span, early, middle.root), middle)]
        self.cached[self.count] = new
        for i in range(self.first_cached, keep):
            del self.cached[i]
        self.count, self.tip, self.first_cached = end, after, keep

    def publish(self):
        headers = [group.header for group in self.groups]
        span, declarations, root, seed = public_cover(self.context, headers, self.oracle)
        openings = [g.word.open(selection(seed, g.header.span.lo)) for g in self.groups]
        public = hashed(b"CAPTINS1", self.context, span.wire(), root, seed)
        terminal = FullWord.make(b"T", public, encode([declarations, openings]))
        chosen = self.oracle(b"CAPDONE1", public, terminal.root)[0] & 1
        return encode([[h.wire() for h in headers], terminal.root, terminal.open(chosen)])
