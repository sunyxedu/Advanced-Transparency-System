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
    mass: int | None = None

    def wire(self):
        require(type(self.early) is bytes and type(self.middle) is bytes and len(self.early) in (32,64)
                and len(self.early) == len(self.middle), "invalid group commitment")
        result = self.span.wire()+self.early+self.middle
        if self.mass is not None:
            require(len(self.early) == 64 and uint(self.mass) and self.mass >= self.span.hi-self.span.lo,
                    "invalid private work mass")
            result += pack(">Q",self.mass)
        return result

    @classmethod
    def parse(cls, data):
        require(type(data) is bytes and len(data) in (144,208,216), "invalid group header")
        if len(data) == 216:
            result = cls(Span.parse(data[:80]),data[80:144],data[144:208],int.from_bytes(data[208:],"big"))
            result.wire()
            return result
        mid = (len(data)+80)//2
        return cls(Span.parse(data[:80]), data[80:mid], data[mid:])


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
    def make(cls, kind, instance, data, *, bound=False):
        commitment = hashed(b"CAPWIT02", kind, instance, data) if bound else b""
        if bound:
            instance = hashed(b"CAPINST2", instance, commitment)
        nodes = tuple(hashed(b"CAPWORD1", kind, instance, bytes([i]), data) for i in (0, 1))
        return cls(data, nodes, commitment+hashed(b"CAPPAIR1", kind, instance, *nodes))

    def open(self, chosen):
        return [self.data, self.nodes[1-chosen]]


def read_word(kind, instance, root, chosen, opening):
    require(type(root) is bytes and len(root) in (32,64) and type(opening) is list and len(opening) == 2,
            "missing oracle commitment or opening")
    body, sibling = opening
    require(type(body) is bytes, "invalid witness body")
    if len(root) == 64:
        commitment, root = root[:32], root[32:]
        require(hashed(b"CAPWIT02", kind, instance, body) == commitment, "wrong committed witness")
        instance = hashed(b"CAPINST2", instance, commitment)
    require(answer_root(kind, instance, chosen, body, sibling) == root, "wrong oracle opening")
    return body


def selection(seed, index):
    return (seed[0] ^ index) & 1


def leaf_instance(context, span):
    return hashed(b"CAPLINS1", context, span.wire())


class FullAtoms:
    identifier = None

    @staticmethod
    def make(context, span, data, bound):
        return FullWord.make(b"L", leaf_instance(context, span), data, bound=bound)

    @staticmethod
    def open(word, span, seed):
        return word.open(selection(seed, span.lo))

    @staticmethod
    def open_mass(_opening):
        return 1

    @staticmethod
    def word_mass(_word):
        return 1

    @staticmethod
    def check(context, span, root, seed, opening, check_atom):
        body = read_word(b"L", leaf_instance(context, span), root, selection(seed, span.lo), opening)
        check_atom(span, body)


def proof_profile(context, bound, atom_codec):
    ctx = hashed(b"CAPBOUND", context) if bound else context
    if atom_codec.identifier is not None:
        require(digest(atom_codec.identifier), "invalid atomic proof type")
        ctx = hashed(b"CAPTYPE2", ctx, atom_codec.identifier)
    return ctx


def middle_instance(context, span, early, seed, mass=None):
    if mass is not None:
        return hashed(b"CAPMINM1",context,span.wire(),early,pack(">Q",mass),seed)
    return hashed(b"CAPMINS1", context, span.wire(), early, seed)


def lower_seed(context, span, early, mass, oracle):
    if mass is not None:
        return oracle(b"CAPLOWM1",context,span.wire(),early,pack(">Q",mass))
    return oracle(b"CAPLOWR1",context,span.wire(),early)


def leaf_cap(context, span, root):
    require(span.hi == span.lo+1 and type(root) is bytes and len(root) in (32,64), "invalid atomic commitment")
    return root[:-32]+hashed(b"CAPATOM1", context, span.wire(), root)


def merge_caps(left, right):
    a, left_root = left
    b, right_root = right
    size = a.hi-a.lo
    require(size == b.hi-b.lo and size.bit_count() == 1 and a.lo % (2*size) == 0,
            "invalid aligned group join")
    span = a.then(b)
    require(len(left_root) == len(right_root) and len(left_root) in (32,64), "incompatible subtree commitments")
    witness = (hashed(b"CAPWJON2", span.wire(), left_root[:32], right_root[:32])
               if len(left_root) == 64 else b"")
    return span, witness+hashed(b"CAPJOIN1", span.wire(), left_root, right_root)


def fold_complete(parts):
    require(parts and len(parts).bit_count() == 1, "incomplete atomic group")
    while len(parts) > 1:
        parts = [merge_caps(parts[i], parts[i+1]) for i in range(0, len(parts), 2)]
    return parts[0]


def weighted_leaf(context, span, root, mass):
    require(uint(mass) and mass > 0 and type(root) is bytes and len(root) == 64, "invalid weighted atom")
    first = leaf_cap(context, span, root)
    w = pack(">Q", mass)
    return span, mass, hashed(b"CAPWALF1", span.wire(), w, first[:32])+hashed(b"CAPWALF2", span.wire(), w, first)


def weighted_join(left, right):
    a, am, ac = left
    b, bm, bc = right
    span = a.then(b)
    width = a.hi-a.lo
    require(uint(am+bm) and width == b.hi-b.lo and a.lo % (2*width) == 0 and width.bit_count() == 1,
            "invalid aligned work commitment")
    weights = pack(">QQ", am, bm)
    witness = hashed(b"CAPWAMG1", span.wire(), weights, ac[:32], bc[:32])
    return span, am+bm, witness+hashed(b"CAPWAMG2", span.wire(), weights, ac, bc)


def weighted_frontier(frontier):
    require(frontier, "empty work commitment")
    span, mass, _ = frontier[0]
    for other, weight, _ in frontier[1:]:
        span = span.then(other)
        mass += weight
    require(uint(mass), "unbounded work commitment")
    witnesses = [[s.wire(), w, cap[:32]] for s,w,cap in frontier]
    roots = [[s.wire(), w, cap] for s,w,cap in frontier]
    return span, mass, hashed(b"CAPWFRT1", span.wire(), encode(witnesses))+hashed(b"CAPAFRT1", span.wire(), encode(roots))


def weighted_group(parts):
    frontier = []
    for item in parts:
        width = item[0].hi-item[0].lo
        while frontier and item[0].lo % (2*width) == width and frontier[-1][0].hi-frontier[-1][0].lo == width:
            item = weighted_join(frontier.pop(), item)
            width *= 2
        frontier.append(item)
    return weighted_frontier(frontier)


def cover_span(headers, *, provisional=False):
    require(headers, "missing current groups")
    weighted = headers[0].mass is not None
    require(all((h.mass is not None) == weighted for h in headers), "mixed grouping rules")
    if weighted:
        require(all(uint(h.mass) and h.mass >= h.span.hi-h.span.lo for h in headers) and uint(sum(h.mass for h in headers)),
                "unbounded group mass")
    else:
        require(len(headers) <= 64+int(provisional), "invalid dyadic group count")
    if provisional:
        tail = headers[-1].span
        require(tail.hi == tail.lo+1, "invalid provisional singleton")
        if len(headers) == 1:
            require(tail.lo == 0, "provisional prefix is missing its start")
            return tail
        return cover_span(headers[:-1]).then(tail)
    if weighted:
        span = headers[0].span
        require(span.lo == 0, "missing genesis work")
        for following in headers[1:]:
            span = span.then(following.span)
        return span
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


def cover_witness(context, span, headers):
    return hashed(b"CAPWVEC2", context, span.wire(),
                  encode([[h.span.wire(), h.middle[:32]] for h in headers]))


def list_root(context, span, values, headers, provisional=False):
    if len(headers[0].early) == 64:
        witness = cover_witness(context, span, headers)
        return hashed(b"CAPTAIL2" if provisional else b"CAPLIST2", context, span.wire(), witness, encode(values))
    return hashed(b"CAPTAIL1" if provisional else b"CAPLIST1", context, span.wire(), encode(values))


def public_cover(context, headers, oracle, *, provisional=False):
    """Run the challenge oracle only on public data, outside the three relations."""
    span = cover_span(headers, provisional=provisional)
    values = [[h.wire(), lower_seed(context,h.span,h.early,h.mass,oracle)] for h in headers]
    root = list_root(context, span, values, headers, provisional)
    if len(headers[0].early) == 64:
        # The witness commitment must be available at the first prover message.
        seed = oracle(b"CAPCOVR2", context, span.wire(), cover_witness(context, span, headers), root)
    else:
        seed = oracle(b"CAPCOVR1", context, span.wire(), root)
    return span, values, root, seed


@dataclass(frozen=True, slots=True)
class Atom:
    span: Span
    word: object


@dataclass(frozen=True, slots=True)
class Group:
    header: Header
    word: FullWord


def check_middle(context, header, seed, answers, check_atom, atom_codec=FullAtoms, fine_check=None):
    """Deterministic verification of the leaf responses with a supplied challenge."""
    rows = decode(answers)
    weighted = header.mass is not None
    if weighted:
        require(callable(fine_check) and type(rows) is list and len(rows) == 2 and type(rows[1]) is bytes,
                "missing fine raw boundary evidence")
        rows, boundary = rows
    require(type(rows) is list and len(rows) == header.span.hi-header.span.lo, "bad atomic count")
    parts = []
    for row in rows:
        require(type(row) is list and len(row) == 3, "bad atomic answer")
        span = Span.parse(row[0])
        require(type(row[1]) is bytes and len(row[1]) == len(header.early), "wrong atomic proof profile")
        atom_codec.check(context, span, row[1], seed, row[2], check_atom)
        if weighted:
            parts.append(weighted_leaf(context, span, row[1], atom_codec.open_mass(row[2])))
        else:
            parts.append((span, leaf_cap(context, span, row[1])))
    if weighted:
        require(weighted_group(parts) == (header.span,header.mass,header.early), "incorrect weighted atomic coverage")
        fine_check(header,[part[0] for part in parts],boundary)
    else:
        require(fold_complete(parts) == (header.span, header.early), "wrong ordered atomic commitment")


def check_terminal(context, span, root, seed, body, check_atom, check_boundaries=None, *, provisional=False,
                   atom_codec=FullAtoms, fine_check=None, group_limit=64):
    """Deterministic verifier for the terminal public statement (span, root, seed)."""
    value = decode(body)
    bound = check_boundaries is not None
    require(type(value) is list and len(value) == (3 if bound else 2), "bad terminal witness")
    declarations, openings = value[:2]
    require(type(declarations) is list and type(openings) is list and len(declarations) == len(openings)
            and len(declarations) <= group_limit+int(provisional),
            "incomplete middle declarations")
    headers = []
    for claim in declarations:
        require(type(claim) is list and len(claim) == 2 and digest(claim[1]), "invalid group challenge")
        headers.append(Header.parse(claim[0]))
    require(cover_span(headers, provisional=provisional) == span
            and all(len(h.early) == (64 if bound else 32) and (h.mass is not None) == (fine_check is not None)
                    for h in headers),
            "incorrect terminal span or proof profile")
    require(list_root(context, span, declarations, headers, provisional) == root, "unbound group challenges")
    if bound:
        require(type(value[2]) is bytes, "missing boundary openings")
        check_boundaries(headers, value[2])
    for header, (_, lower), opening in zip(headers, declarations, openings, strict=True):
        public = middle_instance(context, header.span, header.early, lower,header.mass)
        answers = read_word(b"M", public, header.middle, selection(seed, header.span.lo), opening)
        check_middle(context, header, lower, answers, check_atom, atom_codec,fine_check)


def verify(context, before, atoms, packet, check_atom, *, oracle=coins, check_boundaries=None, provisional=False,
           atom_codec=FullAtoms, fine_check=None, group_limit=64):
    bound = check_boundaries is not None
    require(digest(context) and digest(before) and uint(atoms) and atoms > 0, "bad expected prefix")
    if bound:
        require(callable(check_boundaries), "missing original boundary predicate")
    context = proof_profile(context, bound, atom_codec)
    require(uint(group_limit) and group_limit > 0, "invalid reader group budget")
    if fine_check is not None:
        require(bound and callable(fine_check), "work-weighted profile requires raw state openings")
        context = hashed(b"CAPMASS1", context, pack(">Q", group_limit))
    outer = decode(packet)
    require(type(outer) is list and len(outer) == 3 and type(outer[0]) is list
            and type(outer[1]) is bytes and len(outer[1]) == (64 if bound else 32), "bad published prefix")
    require(len(outer[0]) <= group_limit+int(provisional), "reader group budget exceeded")
    headers = [Header.parse(data) for data in outer[0]]
    require(all(len(h.early) == len(outer[1]) and (h.mass is not None) == (fine_check is not None) for h in headers),
            "wrong published proof profile")
    span, _, root, seed = public_cover(context, headers, oracle, provisional=provisional)
    require(span.before == before and span.hi == atoms, "wrong original prefix")
    public = hashed(b"CAPTINS1", context, span.wire(), root, seed)
    chosen = oracle(b"CAPDONE1", public, outer[1])[0] & 1
    body = read_word(b"T", public, outer[1], chosen, outer[2])
    check_terminal(context, span, root, seed, body, check_atom, check_boundaries, provisional=provisional,
                   atom_codec=atom_codec, fine_check=fine_check, group_limit=group_limit)
    return span.after


class Archive:
    def __init__(self, context, initial, *, oracle=coins, cache_ratio=1, restore=None, witness_bound=False,
                 atom_codec=FullAtoms):
        require(digest(context) and digest(initial), "bad prefix context")
        require(type(cache_ratio) is int and cache_ratio >= 1 and (cache_ratio == 1 or callable(restore)),
                "an evicting archive needs a replay source")
        require(type(witness_bound) is bool, "invalid proof profile")
        self.context = proof_profile(context, witness_bound, atom_codec)
        self.atom_codec = atom_codec
        self.witness_bound = witness_bound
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
                yield Atom(span, self.atom_codec.make(self.context, span, data, self.witness_bound))
            require(next(restored, absent) is absent, "extra restored atomic witness")
        for i in range(max(lo, keep), self.count):
            yield self.cached[i]
        yield new

    def _next_atom(self, after, witness):
        require(type(witness) is bytes, "invalid atomic witness")
        span = Span(self.count, self.count+1, self.tip, after)
        return Atom(span, self.atom_codec.make(self.context, span, witness, self.witness_bound))

    def _middle(self, span, early, atoms):
        seed = self.oracle(b"CAPLOWR1", self.context, span.wire(), early)
        rows, parts = [], []
        for atom in atoms:
            rows.append([atom.span.wire(), atom.word.root, self.atom_codec.open(atom.word, atom.span, seed)])
            parts.append((atom.span, leaf_cap(self.context, atom.span, atom.word.root)))
        require(fold_complete(parts) == (span, early), "restored data differ from the committed prefix")
        public = middle_instance(self.context, span, early, seed)
        middle = FullWord.make(b"M", public, encode(rows), bound=self.witness_bound)
        return Group(Header(span, early, middle.root), middle)

    def tail_group(self, after, witness):
        """Certify from the last full state without making a carry or consuming a cache slot."""
        atom = self._next_atom(after, witness)
        early = leaf_cap(self.context, atom.span, atom.word.root)
        return self._middle(atom.span, early, (atom,))

    def append(self, after, witness):
        new = self._next_atom(after, witness)
        span, end = new.span, new.span.hi
        early = leaf_cap(self.context, span, new.word.root)
        cut = len(self.groups)
        while cut and self.groups[cut-1].header.span.hi-self.groups[cut-1].header.span.lo == span.hi-span.lo:
            cut -= 1
            old = self.groups[cut].header
            span, early = merge_caps((old.span, old.early), (span, early))
        keep = end - (end+self.cache_ratio-1)//self.cache_ratio
        group = self._middle(span, early, self._source(span.lo, keep, new))
        # Publish the new cover only after all recovered commitments have matched.
        self.groups[cut:] = [group]
        self.cached[self.count] = new
        for i in range(self.first_cached, keep):
            del self.cached[i]
        self.count, self.tip, self.first_cached = end, after, keep

    def publish(self, *, boundary=None, tail=None):
        require((type(boundary) is bytes if self.witness_bound else boundary is None), "wrong boundary witness profile")
        groups = self.groups
        if tail is not None:
            require(type(tail) is Group and tail.header.span.lo == self.count and tail.header.span.before == self.tip
                    and len(tail.header.early) == (64 if self.witness_bound else 32), "wrong provisional group")
            groups = [*groups, tail]
        headers = [group.header for group in groups]
        span, declarations, root, seed = public_cover(self.context, headers, self.oracle, provisional=tail is not None)
        openings = [g.word.open(selection(seed, g.header.span.lo)) for g in groups]
        public = hashed(b"CAPTINS1", self.context, span.wire(), root, seed)
        fields = [declarations, openings]
        if self.witness_bound:
            fields.append(boundary)
        terminal = FullWord.make(b"T", public, encode(fields), bound=self.witness_bound)
        chosen = self.oracle(b"CAPDONE1", public, terminal.root)[0] & 1
        return encode([[h.wire() for h in headers], terminal.root, terminal.open(chosen)])
