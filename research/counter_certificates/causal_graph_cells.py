"""Write-once causal row, occurrence and issuance cells for a hash-authenticated source prefix."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from monotone_graph import Layout, Reader
from packed_digit_runs import require
from single_row_history import Row, replacements
from vindex_history import digest, uint


def H(tag, *parts):
    return sha256(tag + b''.join(parts)).digest()


def word(x):
    return pack('>Q', x)


def key_bytes(k):
    return k.to_bytes(32, 'big')


def optional(k):
    return b'\0' if k is None else b'\1' + key_bytes(k)


def read_key(r):
    tag = r.number(1)
    require(tag <= 1, 'invalid graph key flag')
    return int.from_bytes(r.take(32), 'big') if tag else None


@dataclass(frozen=True, slots=True)
class Resource:
    row: Row
    creator: int
    spender: int = 0
    death: int = 0

    def wire(self):
        a = self.row
        last = b'' if a.key is None else word(a.last) + a.leaf
        return (b'R' + pack('>QQ', a.ordinal, a.born) + optional(a.key) + optional(a.successor) + word(a.count)
                + last + a.chain + pack('>QQQ', self.creator, self.spender, self.death))

    @classmethod
    def parse(cls, data):
        r = Reader(data)
        require(r.take(1) == b'R', 'expected a resource cell')
        ordinal, born = r.number(8), r.number(8)
        key, successor, count = read_key(r), read_key(r), r.number(8)
        require(key is None or successor is None or key < successor, 'invalid resource range')
        last, leaf = (r.number(8), r.take(32)) if key is not None else (None, None)
        require((key is None and count == 0) or (key is not None and count > 0 and last < born), 'invalid graph rank')
        row = Row(ordinal, born, key, successor, count, last, leaf, r.take(32))
        out = cls(row, r.number(8), r.number(8), r.number(8))
        require((out.spender == 0) == (out.death == 0) and (not out.spender or born <= out.death), 'invalid spend stamp')
        r.done()
        return out


@dataclass(frozen=True, slots=True)
class Event:
    frame: int
    end: int
    consumed: int
    first: int
    born: int
    key: int
    pos: int
    leaf: bytes
    tape: bytes

    def wire(self):
        return b'E' + pack('>QQQQB', self.frame, self.end, self.consumed, self.first, self.born) + key_bytes(self.key) + word(self.pos) + self.leaf + self.tape

    @classmethod
    def parse(cls, data):
        r = Reader(data)
        require(r.take(1) == b'E', 'expected an event cell')
        f, end, old, first, count = r.number(8), r.number(8), r.number(8), r.number(8), r.number(1)
        require(f > 0 and count in (1, 2) and old < first, 'invalid event counters')
        result = cls(f, end, old, first, count, int.from_bytes(r.take(32), 'big'), r.number(8), r.take(32), r.take(32))
        r.done()
        return result


@dataclass(frozen=True, slots=True)
class Cut:
    size: int
    events: int
    rows: int
    raw: bytes
    continuation: bytes
    journal: bytes
    tape: bytes

    def wire(self):
        return b'C' + pack('>QQQ', self.size, self.events, self.rows) + self.raw + self.continuation + self.journal + self.tape

    @classmethod
    def parse(cls, data):
        r = Reader(data)
        require(r.take(1) == b'C', 'expected an original issuance')
        cut = cls(r.number(8), r.number(8), r.number(8), r.take(32), r.take(32), r.take(32), r.take(32))
        r.done()
        return cut


def frame_seed(scope, frame, old, new):
    return H(b'MGframe1', scope, old.tape, pack('>QQQ', frame, old.size, new.size), old.continuation,
             new.continuation, new.raw, new.journal)


def emit(prev, key, pos, leaf):
    return H(b'MGemit01', prev, key_bytes(key), word(pos), leaf)


def finish(value):
    return H(b'MGclose1', value)


class Rules:
    def __init__(self, origin, policy, initial_vm, source_image, bits):
        require(type(origin) is bytes and all(map(digest, (policy, initial_vm, source_image))) and
                type(bits) is int and 1 <= bits <= 60, 'invalid causal graph profile')
        self.policy, self.initial_vm, self.bits = policy, initial_vm, bits
        self.stride = 1 << bits
        self.scope = H(b'MGscope1', word(len(origin)), origin, policy, initial_vm, source_image, bytes([bits]))
        self.layout = Layout(self.scope, bits+2)
        self.sentinel = Row(0, 0, None, None, 0, None, None, H(b'MGsent01', self.scope))
        self.genesis = Cut(0, 0, 1, sha256(b'').digest(), initial_vm, bytes(32), H(b'MGstart0', self.scope))

    def start(self, key):
        return H(b'MGkey001', self.scope, key_bytes(key))

    def event(self, key, rank, position, leaf, previous):
        chain = H(b'MGchain1', self.scope, key_bytes(key), pack('>QQ', rank, position), leaf, previous)
        return [rank, position, leaf, chain]

    def at(self, kind, index):
        require(uint(index) and index < self.stride, 'graph namespace exhausted')
        return kind * self.stride + index

    def deps(self, addr, value):
        kind, i = divmod(addr, self.stride)
        if kind == 0:
            v = Resource.parse(value)
            require(v.row.ordinal == i, 'misaddressed original row')
            return tuple(self.at(1, j) for j in (v.creator, v.spender) if j)
        if kind == 1:
            e = Event.parse(value)
            require(i > 0 and e.first+e.born <= self.stride, 'unavailable minted rows')
            out = [self.at(2, e.frame-1), self.at(2, e.frame), self.at(0, e.consumed)]
            if i > 1:
                out.append(self.at(1, i-1))
            return [*out, *(self.at(0, e.first+d) for d in range(e.born))]
        require(kind == 2, 'unassigned graph namespace')
        c = Cut.parse(value)
        require(0 < c.rows <= self.stride and c.events < self.stride, 'incorrect graph high water')
        return ([self.at(2, i-1)] if i else []) + ([self.at(1, c.events)] if c.events else [])

    def extension(self, addr, old, new):
        require(new is not None, 'graph cells cannot be erased')
        if old is not None:
            require(addr < self.stride, 'immutable source fact changed')
            a, b = Resource.parse(old), Resource.parse(new)
            require((a.row, a.creator) == (b.row, b.creator) and not a.spender and b.spender,
                    'an original row can only acquire its first spend')

    def check(self, addr, data, opened):
        kind, i = divmod(addr, self.stride)
        if kind == 0:
            r = Resource.parse(data)
            if i == 0:
                require(r.row == self.sentinel and not r.creator, 'different genesis resource')
            else:
                require(r.creator > 0, 'unminted resource')
                creator = Event.parse(opened[self.at(1, r.creator)])
                require(creator.first <= i < creator.first+creator.born and r.row.born == creator.end,
                        'different causal creator')
            if r.spender:
                consumer = Event.parse(opened[self.at(1, r.spender)])
                require(consumer.consumed == i and consumer.end == r.death and r.spender > r.creator,
                        'different causal consumer')
        elif kind == 1:
            e = Event.parse(data)
            earlier = Cut.parse(opened[self.at(2, e.frame-1)])
            later = Cut.parse(opened[self.at(2, e.frame)])
            require(earlier.events < i <= later.events and earlier.size <= e.pos < e.end == later.size,
                    'event outside the original frame')
            if i == earlier.events+1:
                expected, prior_tape = earlier.rows, frame_seed(self.scope, e.frame, earlier, later)
            else:
                prior = Event.parse(opened[self.at(1, i-1)])
                require(prior.frame == e.frame, 'event sequence skipped a frame')
                expected, prior_tape = prior.first+prior.born, prior.tape
            require(e.first == expected and e.tape == emit(prior_tape, e.key, e.pos, e.leaf),
                    'different source event or mint range')
            old = Resource.parse(opened[self.at(0, e.consumed)])
            require((old.spender, old.death) == (i, e.end) and old.creator < i, 'incorrect original spend')
            new = replacements(self, old.row, e.key, e.pos, e.leaf, e.first, e.end)
            require(len(new) == e.born, 'incorrect split cardinality')
            for row in new:
                actual = Resource.parse(opened[self.at(0, row.ordinal)])
                require(actual.row == row and actual.creator == i, 'different original output row')
        else:
            c = Cut.parse(data)
            if not i:
                require(c == self.genesis, 'incorrect graph source genesis')
                return
            old = Cut.parse(opened[self.at(2, i-1)])
            require(old.size < c.size and old.events <= c.events, 'nonmonotone source cut')
            if old.events == c.events:
                total, last = old.rows, frame_seed(self.scope, i, old, c)
            else:
                end = Event.parse(opened[self.at(1, c.events)])
                require(end.frame == i and end.end == c.size, 'incorrect final source event')
                total, last = end.first+end.born, end.tape
            require(total == c.rows and c.tape == finish(last), 'incorrect original cut seal')
