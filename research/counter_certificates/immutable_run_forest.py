"""Persistent online positional commitments built from sealed static vectors of child roots."""

from dataclasses import dataclass
from math import isqrt
from struct import pack

import external_prefix_caps as caps
from packed_digit_runs import require
from vindex_history import digest, uint


def capacity_ladder(horizon, max_digit_bits=None):
    require(uint(horizon) and horizon > 0, "invalid row horizon")
    require(max_digit_bits is None or type(max_digit_bits) is int and max_digit_bits > 0, "invalid rank width cap")
    sizes = [1]
    while sizes[-1] <= horizon:
        child = sizes[-1]
        exponent = min(max(1, isqrt(isqrt(child))), (horizon // child).bit_length())
        if max_digit_bits is not None:
            exponent = min(exponent, max_digit_bits)
        sizes.append(child << exponent)
    return tuple(sizes)


def occupied(count):
    return [j for j in range(count.bit_length()) if count & (1 << j)]


def consumed(count):
    return (count ^ (count + 1)).bit_length() - 1


@dataclass(frozen=True, slots=True)
class Pin:
    count: int
    root: bytes


@dataclass(frozen=True, slots=True)
class Node:
    name: bytes
    vector: object = None
    children: tuple = ()


@dataclass(frozen=True, slots=True)
class Link:
    name: bytes
    header: Node
    tail: object


class Profile:
    def __init__(self, backend, context, horizon, *, arities=None, max_digit_bits=None):
        require(digest(context) and uint(horizon) and horizon > 0, "invalid immutable row profile")
        self.backend, self.horizon = backend, horizon
        if arities is None:
            self.sizes = capacity_ladder(horizon, max_digit_bits)
        else:
            require(max_digit_bits is None, "choose explicit arities or a width cap")
            sizes = [1]
            for b in arities:
                require(type(b) is int and b >= 2 and b.bit_count() == 1, "invalid finite row arity")
                sizes.append(sizes[-1] * b)
            require(sizes[-1] > horizon, "insufficient tier capacity")
            self.sizes = tuple(sizes)
        self.arities = tuple(v // u for u, v in zip(self.sizes, self.sizes[1:]))
        require(all(min(b, 1 << ((horizon // child).bit_length()-1)) in backend.bases
                    for b, child in zip(self.arities, self.sizes) if child <= horizon), "undersized public setup")
        self.context = caps.hashed(b"IR-suite1", context, backend.identity, pack(">Q", horizon),
                                   bytes(b.bit_length() - 1 for b in self.arities))
        self.end = caps.hashed(b"IR-end01", self.context)
        self.vacant = caps.hashed(b"IR-hole1", self.context)

    def degree(self, rank):
        return self.arities[rank - 1]

    def digits(self, n):
        require(uint(n) and n <= self.horizon, "invalid row cutoff")
        out = []
        while n:
            n, digit = divmod(n, self.arities[len(out)])
            out.append(digit)
        return out

    def block(self, kind, rank, size, c):
        return caps.hashed(kind, self.context, pack(">BB", rank, size.bit_length()-1), c)

    def values(self, count, names):
        bits = occupied(count)
        require(len(names) == len(bits) and all(map(digest, names)), "incorrect live run header")
        width = 1 << (count.bit_length() - 1).bit_length() if count else 0
        rows = [self.vacant] * width
        for i, name in zip(bits, names, strict=True):
            rows[i] = name
        return rows

    def empty(self, rank):
        return caps.hashed(b"IR-null1", self.context, bytes([rank]))

    def header_name(self, rank, count, names):
        values = self.values(count, names)
        return self.block(b"IR-head1", rank, len(values), self.backend.commit(values)) if count else self.empty(rank)

    def run_name(self, rank, children):
        return self.block(b"IR-run01", rank, len(children), self.backend.commit(children))

    def link(self, rank, header, tail):
        return caps.hashed(b"IR-link1", self.context, bytes([rank]), header, tail)

    def pin(self, count, name):
        return Pin(count, caps.hashed(b"IR-root1", self.context, pack(">Q", count), name))

    def fold(self, heads, tail):
        for rank in range(len(heads), 0, -1):
            tail = self.link(rank, heads[rank-1], tail)
        return tail


def advance(p, old, row, packet):
    """Verify one adjacent transition from only the accepted cut, new row digest and packet."""
    require(isinstance(old, Pin) and digest(old.root) and digest(row) and old.count < p.horizon, "invalid append")
    remaining = old.count
    wire = caps.decode(packet)
    require(type(wire) is list and len(wire) == 2 and type(wire[0]) is list and digest(wire[1]), "invalid carry tape")
    entries, tail = wire
    old_heads, new_heads = [], []
    carry = row
    for rank, entry in enumerate(entries, 1):
        require(rank <= len(p.arities) and carry is not None and type(entry) is list and len(entry) == 2 and
                all(type(x) is list for x in entry), "extra or invalid row carry")
        present = remaining > 0
        remaining, count = divmod(remaining, p.degree(rank))
        names, bodies = entry
        old_name = p.header_name(rank, count, names)
        if present:
            old_heads.append(old_name)
        j = consumed(count)
        require(len(bodies) == j, "incorrect number of consumed runs")
        for height, values in enumerate(bodies):
            require(type(values) is list and len(values) == 1 << height and
                    p.run_name(rank, values) == names[height], "wrong old run contents")
        children = [v for body in reversed(bodies) for v in body] + [carry]
        carry = p.run_name(rank, children)
        if count + 1 == p.degree(rank):
            new_heads.append(p.empty(rank))
        else:
            new_heads.append(p.header_name(rank, count + 1, [carry, *names[j:]]))
            carry = None
    require(carry is None and (remaining or tail == p.end), "incomplete carry or wrong tail")
    require(p.pin(old.count, p.fold(old_heads, tail)) == old, "wrong starting immutable row head")
    return p.pin(old.count + 1, p.fold(new_heads, tail))


class Archive:
    def __init__(self, p):
        self.p = p
        self.links = [None]
        self.cuts = [p.pin(0, p.end)]

    def run(self, rank, children):
        prepared = self.p.backend.prepare(tuple(child.name for child in children))
        return Node(self.p.block(b"IR-run01", rank, len(children), prepared.commitment), prepared, children)

    def header(self, rank, count, peaks):
        if not count:
            return Node(self.p.empty(rank))
        values = self.p.values(count, [peaks[i].name for i in occupied(count)])
        prepared = self.p.backend.prepare(values)
        return Node(self.p.block(b"IR-head1", rank, len(values), prepared.commitment), prepared,
                    tuple(peaks.get(i) for i in range(len(values))))

    def append(self, row):
        p = self.p
        old = self.cuts[-1]
        require(digest(row) and old.count < p.horizon, "invalid new record")
        remaining = old.count
        tail = self.links[-1]
        tape, changed = [], []
        carry = Node(row)
        for rank in range(1, len(p.arities) + 1):
            remaining, count = divmod(remaining, p.degree(rank))
            peaks = {}
            if tail is not None:
                peaks = {i: tail.header.children[i] for i in occupied(count)}
                tail = tail.tail
            j = consumed(count)
            names = [peaks[i].name for i in occupied(count)]
            old_runs = [peaks.pop(i).children for i in range(j)]
            tape.append([names, [[x.name for x in run] for run in old_runs]])
            children = tuple(x for run in reversed(old_runs) for x in run) + (carry,)
            carry = self.run(rank, children)
            if count + 1 == p.degree(rank):
                changed.append(self.header(rank, 0, {}))
            else:
                peaks[j] = carry
                changed.append(self.header(rank, count + 1, peaks))
                break
        base = tail.name if tail else p.end
        proof = caps.encode([tape, base])
        for rank in range(len(changed), 0, -1):
            header = changed[rank-1]
            base = p.link(rank, header.name, base)
            tail = Link(base, header, tail)
        pin = p.pin(old.count + 1, base)
        self.links.append(tail)
        self.cuts.append(pin)
        return pin, proof

    def opening(self, n, position):
        p = self.p
        require(uint(n) and n < len(self.links) and uint(position) and position < n, "unknown immutable row")
        rank, offsets = path(p, n, position)
        link, prefix = self.links[n], []
        for _ in range(1, rank):
            prefix.append(link.header.name)
            link = link.tail
        node = link.header
        chain = []
        for _, _, _, index in offsets:
            child = node.children[index]
            chain.append([node.vector.commitment, node.vector.openings[index], child.name])
            node = child
        return caps.encode([prefix, link.tail.name if link.tail else p.end, chain])


def path(p, count, position):
    digits = p.digits(count)
    stop = count
    for rank, digit in enumerate(digits, 1):
        width = p.sizes[rank-1]
        start = stop - digit * width
        if start <= position < stop:
            j = (position - start) // width
            height = (j ^ digit).bit_length() - 1
            header_arity = 1 << (digit.bit_length() - 1).bit_length()
            steps = [(b"IR-head1", rank, header_arity, height),
                     (b"IR-run01", rank, 1 << height, j % (1 << height))]
            for lower in range(rank - 1, 0, -1):
                b = p.degree(lower)
                steps.append((b"IR-run01", lower, b, (position // p.sizes[lower-1]) % b))
            return rank, steps
        stop = start
    raise ValueError("position outside the immutable row cutoff")


def read(p, cp, position, packet):
    require(isinstance(cp, Pin) and digest(cp.root) and uint(position) and position < cp.count, "incorrect row request")
    rank, offsets = path(p, cp.count, position)
    wire = caps.decode(packet)
    require(type(wire) is list and len(wire) == 3, "invalid old row proof")
    prefix, tail, chain = wire
    require(type(prefix) is list and len(prefix) == rank - 1 and all(map(digest, prefix)) and digest(tail) and
            type(chain) is list and len(chain) == len(offsets) and
            (rank < len(p.digits(cp.count)) or tail == p.end), "incorrect row path")
    header = expected = None
    for (kind, level, size, index), opening in zip(offsets, chain, strict=True):
        require(type(opening) is list and len(opening) == 3, "malformed static opening")
        commitment, witness, value = opening
        p.backend.check(size, index, value, commitment, witness)
        name = p.block(kind, level, size, commitment)
        if header is None:
            header = name
        else:
            require(name == expected, "disconnected sealed row")
        expected = value
    require(p.pin(cp.count, p.fold([*prefix, header], tail)) == cp, "different archived cutoff")
    return expected
