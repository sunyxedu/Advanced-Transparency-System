#!/usr/bin/env python3
"""Exact local packed-buffer diagnostic, with original-root hit/gap proofs.

Checks deletable packed controls, cyclic short pages, separately committed
partial tails and detached historical queries. Private dictionaries/bisect
are correctness oracles, not an implementation of a predecessor theorem.
SHAKE output widths model framing only: no concrete security or timing claim.
This does not implement the global radix tree, raw replay or certificates.
"""

import argparse
import ast
from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass, replace
import hashlib
import inspect
import itertools
import json
from pathlib import Path
import random
import textwrap


DOMAIN = b'ats-selective-packed-buffer-v1\x00'


def integer(x, limit):
    return type(x) is int and 0 <= x < limit


class Profile:
    def __init__(self, fanout, packing):
        assert fanout >= 2 and not fanout & (fanout-1)
        assert packing >= 1 and not packing & (packing-1)
        self.b, self.t = fanout, packing
        self.p = 4*fanout*packing
        self.ordinal_bits = self.p.bit_length()
        self.ordinal_mask = (1 << self.ordinal_bits)-1
        self.page_flag = 1 << self.ordinal_bits
        self.lane, self.shift = 1, 0
        while self.lane < self.ordinal_bits+2:
            self.lane <<= 1
            self.shift += 1
        self.mask = (1 << self.lane)-1
        self.word_bytes = max(8, (self.p*self.lane+7)//8)
        self.limit = 1 << (8*self.word_bytes)
        self.digest_bytes = 8*packing*self.word_bytes
        self.identity = (fanout.to_bytes(4, 'big')+
                         packing.to_bytes(4, 'big')+
                         self.word_bytes.to_bytes(4, 'big'))
        unit = ordinals = guards = 0
        for slot in range(self.p):
            offset = slot << self.shift
            unit |= 1 << offset
            ordinals |= self.ordinal_mask << offset
            guards |= 1 << (offset+self.lane-1)
        self.ordinal_word, self.guards = ordinals, guards
        self.broadcast = [0]
        for _ in range(self.p):
            self.broadcast.append(self.broadcast[-1]+unit)
        self.nil = self.hash(b'nil', b'')

    def words(self, *items):
        assert all(integer(x, self.limit) for x in items)
        return b''.join(x.to_bytes(self.word_bytes, 'big') for x in items)

    def hash(self, tag, body):
        return hashlib.shake_256(DOMAIN+self.identity+tag+b'\x00'+body).digest(self.digest_bytes)


class Ledger:
    def __init__(self, profile):
        self.p, self.calls, self.bytes, self.maximum = profile, 0, 0, 0

    def hash(self, tag, body):
        assert len(body) <= 8*self.p.digest_bytes
        self.calls += 1
        self.bytes += len(DOMAIN)+len(self.p.identity)+len(tag)+1+len(body)
        self.maximum = max(self.maximum, len(body))
        return self.p.hash(tag, body)


class Order:
    def __init__(self, p):
        self.p, self.index, self.inverse, self.active, self.count = p, 0, 0, 0, 0
        self.free = list(reversed(range(p.p)))

    def slot(self, rank):
        return (self.index >> (rank << self.p.shift)) & self.p.mask

    def rank(self, slot):
        return (self.inverse >> (slot << self.p.shift)) & self.p.mask

    def insert(self, rank):
        p = self.p
        assert 0 <= rank <= self.count < p.p
        slot = self.free.pop()
        marked = ((self.inverse | p.guards)-p.broadcast[rank]) & self.active
        self.inverse += marked >> (p.lane-1)
        offset = slot << p.shift
        self.inverse = ((self.inverse & ~(p.mask << offset)) | (rank << offset))
        self.active |= 1 << (offset+p.lane-1)
        offset = rank << p.shift
        lower = (1 << offset)-1
        self.index = ((self.index & lower) | (slot << offset) |
                      ((self.index & ~lower) << p.lane))
        self.count += 1
        return slot

    def remove(self, slot):
        p, rank = self.p, self.rank(slot)
        assert self.active & (1 << ((slot << p.shift)+p.lane-1))
        offset = rank << p.shift
        self.index = ((self.index & ((1 << offset)-1)) |
                      ((self.index >> (offset+p.lane)) << offset))
        self.active &= ~(1 << ((slot << p.shift)+p.lane-1))
        marked = ((self.inverse | p.guards)-p.broadcast[rank+1]) & self.active
        self.inverse -= marked >> (p.lane-1)
        self.count -= 1
        self.free.append(slot)

    def audit(self):
        used = [self.slot(i) for i in range(self.count)]
        assert len(set(used)) == self.count
        assert sorted(used+self.free) == list(range(self.p.p))
        assert self.index >> (self.count << self.p.shift) == 0
        expected_active = 0
        for rank, slot in enumerate(used):
            assert self.rank(slot) == rank
            expected_active |= 1 << ((slot << self.p.shift)+self.p.lane-1)
        assert expected_active == self.active
        assert max(self.index, self.inverse, self.active) < self.p.limit


@dataclass(frozen=True)
class Field:
    slot: int
    key: object
    row: object

    def encode(self, p):
        return p.words(self.slot, int(self.key is not None),
                       0 if self.key is None else self.key,
                       0 if self.row is None else self.row)


@dataclass(frozen=True)
class Chunk:
    owner: int
    page: int
    ordinal: int
    fields: tuple

    def encode(self, p):
        return (p.words(self.owner, self.page, self.ordinal, len(self.fields))+
                b''.join(f.encode(p) for f in self.fields))


@dataclass(frozen=True)
class Tree:
    size: int
    hashed: bytes
    body: bytes
    left: object = None
    right: object = None


@dataclass(frozen=True)
class Cell:
    hashed: bytes
    body: bytes
    tree: Tree
    tail: object


@dataclass(frozen=True)
class Position:
    lists: tuple
    trees: tuple


def prove_position(head, prefix, ordinal):
    rank, cell, lists, trees = prefix-1-ordinal, head, [], []
    while True:
        lists.append(cell.body)
        if rank < cell.tree.size:
            tree = cell.tree
            break
        rank -= cell.tree.size
        cell = cell.tail
    while True:
        trees.append(tree.body)
        if rank == 0:
            return Position(tuple(lists), tuple(trees))
        child_size = (tree.size-1)//2
        if rank <= child_size:
            rank -= 1
            tree = tree.left
        else:
            rank -= child_size+1
            tree = tree.right


def verify_position(p, root, prefix, ordinal, chunk, proof):
    if type(proof) is not Position or type(proof.lists) is not tuple or type(proof.trees) is not tuple:
        return False
    if not (0 <= ordinal < prefix <= 2*p.p//p.t):
        return False
    if not proof.lists or not proof.trees or len(proof.lists)+len(proof.trees) > 2*(prefix+1).bit_length()+2:
        return False
    rank, remaining, expected = prefix-1-ordinal, prefix, root
    w, d = p.word_bytes, p.digest_bytes
    size = None
    for i, body in enumerate(proof.lists):
        if type(body) is not bytes or len(body) != w+2*d or p.hash(b'list', body) != expected:
            return False
        size = int.from_bytes(body[:w], 'big')
        if not (0 < size <= remaining) or (size+1) & size:
            return False
        if rank < size:
            if i != len(proof.lists)-1:
                return False
            expected = body[w:w+d]
            break
        rank -= size
        remaining -= size
        expected = body[w+d:]
    else:
        return False
    for i, body in enumerate(proof.trees):
        if type(body) is not bytes or len(body) != (d if size == 1 else 3*d):
            return False
        if p.hash(b'leaf' if size == 1 else b'node', body) != expected:
            return False
        if rank == 0:
            return i == len(proof.trees)-1 and body[:d] == p.hash(b'entry', chunk.encode(p))
        if size == 1:
            return False
        size = (size-1)//2
        if rank <= size:
            rank -= 1
            expected = body[d:2*d]
        else:
            rank -= size+1
            expected = body[2*d:]
    return False


class ChunkLog:
    def __init__(self, ledger):
        self.ledger, self.chunks, self.heads = ledger, [], [None]

    def append(self, chunk):
        p, old = self.ledger.p, self.heads[-1]
        assert chunk.ordinal == len(self.chunks)
        before = self.ledger.calls
        value = self.ledger.hash(b'entry', chunk.encode(p))
        if old and old.tail and old.tree.size == old.tail.tree.size:
            left, right, tail = old.tree, old.tail.tree, old.tail.tail
            body = value+left.hashed+right.hashed
            tree = Tree(1+left.size+right.size, self.ledger.hash(b'node', body), body, left, right)
        else:
            tree = Tree(1, self.ledger.hash(b'leaf', value), value)
            tail = old
        body = p.words(tree.size)+tree.hashed+(tail.hashed if tail else p.nil)
        self.heads.append(Cell(self.ledger.hash(b'list', body), body, tree, tail))
        self.chunks.append(chunk)
        assert self.ledger.calls-before == 3


@dataclass(frozen=True)
class Descriptor:
    owner: int
    page: int
    full: int
    root: bytes
    tail_length: int
    tail_hash: bytes

    def encode(self, p):
        return p.words(self.owner, self.page, self.full, self.tail_length)+self.root+self.tail_hash

    def prefix(self, p):
        return self.full*p.t+self.tail_length


class Page:
    def __init__(self, owner, number, ledger):
        self.owner, self.number, self.ledger = owner, number, ledger
        self.entries, self.log, self.cached = [], ChunkLog(ledger), None

    def append(self, field):
        p = self.ledger.p
        ordinal = len(self.entries)
        self.entries.append(field)
        if len(self.entries) % p.t == 0:
            self.log.append(Chunk(self.owner, self.number, len(self.log.chunks), tuple(self.entries[-p.t:])))
        return ordinal

    def describe(self):
        p = self.ledger.p
        if self.cached and self.cached.prefix(p) == len(self.entries):
            return self.cached
        full, length = divmod(len(self.entries), p.t)
        tail = p.nil
        if length:
            chunk = Chunk(self.owner, self.number, full, tuple(self.entries[-length:]))
            tail = self.ledger.hash(b'entry', chunk.encode(p))
        head = self.log.heads[-1]
        self.cached = Descriptor(self.owner, self.number, full, head.hashed if head else p.nil, length, tail)
        return self.cached


@dataclass(frozen=True)
class Header:
    owner: int
    serial: int
    count: int
    index: int
    selectors: int
    pages: tuple

    def encode(self, p):
        return (p.words(self.owner, self.serial, self.count, self.index, self.selectors)+
                b''.join(page.encode(p) for page in self.pages))

    def slot(self, p, rank):
        return (self.index >> (rank << p.shift)) & p.mask

    def selected(self, p, slot):
        value = (self.selectors >> (slot << p.shift)) & p.mask
        return value >> p.ordinal_bits, value & p.ordinal_mask


@dataclass(frozen=True)
class Opening:
    rank: int
    chunk: Chunk
    position: object


@dataclass(frozen=True)
class Query:
    header: Header
    openings: tuple


@dataclass(frozen=True)
class FrozenPage:
    entries: tuple
    chunks: tuple
    heads: tuple


class Archive:
    def __init__(self, p, pages, checkpoints):
        self.p, self.pages, self.checkpoints = p, pages, checkpoints
        self.probes = 0

    def field(self, header, rank):
        slot = header.slot(self.p, rank)
        code, ordinal = header.selected(self.p, slot)
        self.probes += 1
        return self.pages[header.pages[code].page].entries[ordinal]

    def opening(self, header, rank):
        p, slot = self.p, header.slot(self.p, rank)
        code, ordinal = header.selected(p, slot)
        desc = header.pages[code]
        page = self.pages[desc.page]
        group = ordinal//p.t
        if group < desc.full:
            chunk = page.chunks[group]
            position = prove_position(page.heads[desc.full], desc.full, group)
        else:
            chunk = Chunk(desc.owner, desc.page, group,
                          page.entries[desc.full*p.t:desc.prefix(p)])
            position = None
        return Opening(rank, chunk, position)

    def query(self, checkpoint, key):
        _, header = self.checkpoints[checkpoint]
        lo, hi, before = 0, header.count, self.probes
        while lo < hi:
            mid = (lo+hi)//2
            if self.field(header, mid).key < key:
                lo = mid+1
            else:
                hi = mid
        if lo < header.count and self.field(header, lo).key == key:
            ranks = [lo]
        else:
            ranks = [r for r in (lo-1, lo) if 0 <= r < header.count]
        assert self.probes-before <= (header.count+1).bit_length()+1
        return Query(header, tuple(self.opening(header, r) for r in ranks))


class Pending:
    def __init__(self, profile, owner=7):
        self.p, self.owner, self.ledger = profile, owner, Ledger(profile)
        self.order = Order(profile)
        self.keys, self.handles = [], {}  # Private predecessor correctness oracles.
        self.values = [Field(i, None, None) for i in range(profile.p)]
        self.pages, self.checkpoints, self.events = [], [], Counter()
        self.cursor = self.selectors = 0
        base = self.new_page()
        for field in self.values:
            base.append(field)
            self.selectors |= field.slot << (field.slot << profile.shift)
        self.base = base.describe()
        self.fresh = self.new_page()
        self.capture()
        self.initial_hashes = self.ledger.calls
        assert self.initial_hashes == 3*profile.p//profile.t+1

    def new_page(self):
        page = Page(self.owner, len(self.pages), self.ledger)
        self.pages.append(page)
        return page

    def append_field(self, field):
        p = self.p
        ordinal = self.fresh.append(field)
        assert ordinal < 2*p.p
        offset = field.slot << p.shift
        self.selectors = ((self.selectors & ~(p.mask << offset)) |
                          ((ordinal | p.page_flag) << offset))
        self.events['short_entries'] += 1

    def edit(self, key, row):
        rank = bisect_left(self.keys, key)
        if row is None:
            slot = self.handles.pop(key)
            assert self.keys.pop(rank) == key
            self.order.remove(slot)
            self.values[slot] = Field(slot, None, None)
            self.events['deletions'] += 1
        else:
            if key in self.handles:
                slot = self.handles[key]
                self.events['replacements'] += 1
            else:
                slot = self.order.insert(rank)
                self.handles[key] = slot
                self.keys.insert(rank, key)
                self.events['insertions'] += 1
                self.events['nonsequential_holes'] += slot != self.order.count-1
            self.values[slot] = Field(slot, key, row)
        self.append_field(self.values[slot])
        for _ in range(4):
            if self.cursor == self.p.p:
                break
            self.append_field(self.values[self.cursor])
            self.cursor += 1
        if self.cursor == self.p.p:
            self.base = self.fresh.describe()
            self.selectors &= self.p.ordinal_word
            self.fresh, self.cursor = self.new_page(), 0
            self.events['page_cycles'] += 1

    def capture(self):
        h = Header(self.owner, len(self.checkpoints), self.order.count,
                   self.order.index, self.selectors, (self.base, self.fresh.describe()))
        root = self.ledger.hash(b'header', h.encode(self.p))
        self.checkpoints.append((root, h))
        return len(self.checkpoints)-1

    def receive(self, operations):
        # Validation and ordered lookup below use private correctness oracles.
        if type(operations) not in (tuple, list) or not 1 <= len(operations) <= 2*self.p.t:
            raise ValueError('invalid receive length')
        present = set(self.keys)
        for op in operations:
            if type(op) not in (tuple, list) or len(op) != 2:
                raise ValueError('invalid operation')
            key, row = op
            if not integer(key, self.p.limit) or (row is not None and not integer(row, self.p.limit)):
                raise ValueError('invalid key/row')
            if row is None:
                if key not in present:
                    raise ValueError('delete of missing key')
                present.remove(key)
            else:
                present.add(key)
            if len(present) > self.p.p:
                raise ValueError('capacity exceeded')
        before, old_entries, old_cycles = self.ledger.calls, self.events['short_entries'], self.events['page_cycles']
        for key, row in operations:
            self.edit(key, row)
        checkpoint = self.capture()
        hashes = self.ledger.calls-before
        assert hashes <= 40
        assert self.events['short_entries']-old_entries <= 5*len(operations)
        assert self.events['page_cycles']-old_cycles <= 2
        self.events['receives'] += 1
        self.events['mutations'] += len(operations)
        self.events['max_receive_hashes'] = max(self.events['max_receive_hashes'], hashes)
        self.audit()
        return checkpoint

    def audit(self):
        self.order.audit()
        assert self.order.count == len(self.keys) == len(self.handles)
        assert self.keys == sorted(self.handles)
        for rank, key in enumerate(self.keys):
            slot = self.order.slot(rank)
            assert slot == self.handles[key] and self.values[slot].key == key
        h = self.checkpoints[-1][1]
        for slot, value in enumerate(self.values):
            code, ordinal = h.selected(self.p, slot)
            desc = h.pages[code]
            assert ordinal < desc.prefix(self.p)
            assert self.pages[desc.page].entries[ordinal] == value
        assert self.selectors < self.p.limit
        assert all(len(page.entries) <= 5*self.p.p//4 for page in self.pages)

    def detach(self):
        pages = tuple(FrozenPage(tuple(page.entries), tuple(page.log.chunks), tuple(page.log.heads))
                      for page in self.pages)
        return Archive(self.p, pages, tuple(self.checkpoints))


def bounded_header(p, h):
    if type(h) is not Header or type(h.pages) is not tuple or len(h.pages) != 2:
        return False
    if not all(integer(x, p.limit) for x in (h.owner, h.serial, h.count, h.index, h.selectors)):
        return False
    if h.count > p.p or h.index >> (h.count << p.shift) or h.selectors >> (p.p << p.shift):
        return False
    for desc in h.pages:
        if type(desc) is not Descriptor:
            return False
        if not all(integer(x, p.limit) for x in (desc.owner, desc.page, desc.full, desc.tail_length)):
            return False
        if desc.owner != h.owner or desc.full > 2*p.p//p.t or desc.tail_length >= p.t or desc.prefix(p) >= 2*p.p:
            return False
        if any(type(x) is not bytes or len(x) != p.digest_bytes for x in (desc.root, desc.tail_hash)):
            return False
        if (not desc.full and desc.root != p.nil) or (not desc.tail_length and desc.tail_hash != p.nil):
            return False
    return p.p <= h.pages[0].prefix(p) and h.pages[0].page != h.pages[1].page


def open_field(p, header, opening):
    if type(opening) is not Opening or not integer(opening.rank, header.count):
        return None
    slot = header.slot(p, opening.rank)
    if not 0 <= slot < p.p:
        return None
    code, ordinal = header.selected(p, slot)
    if code not in (0, 1):
        return None
    desc, chunk = header.pages[code], opening.chunk
    if ordinal >= desc.prefix(p) or type(chunk) is not Chunk:
        return None
    group = ordinal//p.t
    if (chunk.owner, chunk.page, chunk.ordinal) != (desc.owner, desc.page, group):
        return None
    if any(not integer(x, p.limit) for x in (chunk.owner, chunk.page, chunk.ordinal)):
        return None
    length = p.t if group < desc.full else desc.tail_length
    if type(chunk.fields) is not tuple or len(chunk.fields) != length:
        return None
    for field in chunk.fields:
        if type(field) is not Field or not integer(field.slot, p.p):
            return None
        if field.key is None:
            if field.row is not None:
                return None
        elif not integer(field.key, p.limit) or not integer(field.row, p.limit):
            return None
    if group < desc.full:
        if not verify_position(p, desc.root, desc.full, group, chunk, opening.position):
            return None
    elif opening.position is not None or p.hash(b'entry', chunk.encode(p)) != desc.tail_hash:
        return None
    field = chunk.fields[ordinal % p.t]
    if field.slot != slot or field.key is None:
        return None
    return field


def verify(p, root, key, proof):
    if not integer(key, p.limit) or type(root) is not bytes or len(root) != p.digest_bytes:
        return False, None
    if type(proof) is not Query or not bounded_header(p, proof.header):
        return False, None
    h = proof.header
    if p.hash(b'header', h.encode(p)) != root or type(proof.openings) is not tuple or len(proof.openings) > 2:
        return False, None
    if not h.count:
        return not proof.openings, None
    fields = [open_field(p, h, op) for op in proof.openings]
    if not fields or any(field is None for field in fields):
        return False, None
    if len(fields) == 1:
        field, rank = fields[0], proof.openings[0].rank
        if field.key == key:
            return True, field.row
        return ((rank == 0 and key < field.key) or
                (rank == h.count-1 and key > field.key)), None
    left, right = proof.openings
    return right.rank == left.rank+1 and fields[0].key < key < fields[1].key, None


def check_controls():
    p, checks = Profile(2, 1), 0
    for permutation in itertools.permutations(range(5)):
        order, keys, handles = Order(p), [], {}
        for key in permutation:
            rank = bisect_left(keys, key)
            handles[key] = order.insert(rank)
            keys.insert(rank, key)
            order.audit()
            assert [handles[k] for k in keys] == [order.slot(r) for r in range(order.count)]
            checks += 1
        for key in permutation:
            order.remove(handles.pop(key))
            keys.remove(key)
            order.audit()
            assert [handles[k] for k in keys] == [order.slot(r) for r in range(order.count)]
            checks += 1
        for key in reversed(permutation):
            rank = bisect_left(keys, key)
            handles[key] = order.insert(rank)
            keys.insert(rank, key)
            order.audit()
            assert [handles[k] for k in keys] == [order.slot(r) for r in range(order.count)]
            checks += 1
    for b, t in ((2, 1), (2, 2), (4, 2), (4, 4)):
        order, handles, keys = Order(Profile(b, t)), {}, []
        for key in range(order.p.p):
            handles[key] = order.insert(0)
            keys.insert(0, key)
            order.audit()
            checks += 1
        for key in keys[::2]:
            order.remove(handles.pop(key))
            keys.remove(key)
            order.audit()
            checks += 1
        for key in range(order.p.p, order.p.p+order.p.p//2):
            rank = len(keys)//2
            handles[key] = order.insert(rank)
            keys.insert(rank, key)
            order.audit()
            assert [handles[k] for k in keys] == [order.slot(r) for r in range(order.count)]
            checks += 1
    rng, order, keys, handles = random.Random(7128), Order(Profile(4, 4)), [], {}
    for _ in range(4000):
        if keys and (len(keys) == order.p.p or rng.randrange(2)):
            key = rng.choice(keys)
            keys.remove(key)
            order.remove(handles.pop(key))
        else:
            key = rng.randrange(100000)
            if key in handles:
                continue
            rank = bisect_left(keys, key)
            handles[key] = order.insert(rank)
            keys.insert(rank, key)
        order.audit()
        assert [handles[k] for k in keys] == [order.slot(r) for r in range(order.count)]
        checks += 1
    for method in (Order.insert, Order.remove):
        syntax = ast.parse(textwrap.dedent(inspect.getsource(method)))
        assert not any(isinstance(node, (ast.Mult, ast.Div, ast.FloorDiv, ast.For, ast.While)) for node in ast.walk(syntax))
    return checks


def mutate_proof(p, root, key, proof, counts):
    malformed = replace(proof, header=replace(proof.header, count=True))
    assert not verify(p, root, key, malformed)[0]
    counts['malformed_headers_rejected'] += 1
    wrong = bytes([root[0] ^ 1])+root[1:]
    assert not verify(p, wrong, key, proof)[0]
    counts['wrong_roots_rejected'] += 1
    if not proof.openings:
        return
    op = proof.openings[0]
    desc = proof.header.pages[proof.header.selected(p, proof.header.slot(p, op.rank))[0]]
    counts['tail_openings' if op.position is None else 'full_chunk_openings'] += 1
    changed = replace(op, chunk=replace(op.chunk, page=op.chunk.page+1))
    assert not verify(p, root, key, replace(proof, openings=(changed,)+proof.openings[1:]))[0]
    counts['wrong_page_rejected'] += 1
    _, ordinal = proof.header.selected(p, proof.header.slot(p, op.rank))
    at = ordinal % p.t
    fields = list(op.chunk.fields)
    fields[at] = replace(fields[at], row=fields[at].row ^ 1)
    changed = replace(op, chunk=replace(op.chunk, fields=tuple(fields)))
    assert not verify(p, root, key, replace(proof, openings=(changed,)+proof.openings[1:]))[0]
    counts['changed_row_rejected'] += 1
    changed = replace(op, rank=proof.header.count)
    assert not verify(p, root, key, replace(proof, openings=(changed,)+proof.openings[1:]))[0]
    counts['wrong_rank_rejected'] += 1
    if op.position is not None:
        position = replace(op.position, lists=op.position.lists+(op.position.lists[-1],))
        changed = replace(op, position=position)
        assert not verify(p, root, key, replace(proof, openings=(changed,)+proof.openings[1:]))[0]
        counts['extra_path_rejected'] += 1
        assert len(op.position.lists)+len(op.position.trees) <= 2*(desc.full+1).bit_length()+2
    if len(proof.openings) == 2:
        assert not verify(p, root, key, replace(proof, openings=tuple(reversed(proof.openings))))[0]
        counts['reversed_gap_rejected'] += 1
        for opening in proof.openings:
            assert not verify(p, root, key, replace(proof, openings=(opening,)))[0]
            counts['incomplete_gap_rejected'] += 1


def check_boundaries():
    p, checked = Profile(2, 2), Counter()
    pending = Pending(p)
    for row in range(1, p.p+1):
        pending.receive([(2*row, row)])
    for row in range(p.p+1, p.p+26):
        pending.receive([(2 if row % 2 else 6, row)])
    archive = pending.detach()
    del pending
    for checkpoint in range(2, len(archive.checkpoints)):
        root, header = archive.checkpoints[checkpoint]
        key = 7  # The gap before physical slot 3, which visits partial tails.
        proof = archive.query(checkpoint, key)
        assert verify(p, root, key, proof) == (True, None)
        bad_headers = (
            replace(header, selectors=p.limit), replace(header, index=p.limit),
            replace(header, owner=True), replace(header, pages=list(header.pages)),
            replace(header, count=p.p+1),
            replace(header, pages=(replace(header.pages[0], tail_length=p.t), header.pages[1])),
            replace(header, pages=(replace(header.pages[0], root=b''), header.pages[1])),
        )
        for changed in bad_headers:
            assert not verify(p, root, key, replace(proof, header=changed))[0]
            checked['bounded_headers_rejected'] += 1
        for invalid_key in (True, -1, p.limit, b'4'):
            assert not verify(p, root, invalid_key, proof)[0]
            checked['bounded_query_keys_rejected'] += 1
        for opening in proof.openings:
            code, ordinal = header.selected(p, header.slot(p, opening.rank))
            desc = header.pages[code]
            if opening.position is None and desc.tail_length:
                page = archive.pages[desc.page]
                # Replace an OLD partial tail by the eventually completed full chunk.
                if desc.full < len(page.chunks):
                    wrong = replace(opening, chunk=page.chunks[desc.full])
                    changed = tuple(wrong if op is opening else op for op in proof.openings)
                    assert not verify(p, root, key, replace(proof, openings=changed))[0]
                    checked['future_full_chunk_rejected_at_old_tail'] += 1
                    assert ordinal//p.t == desc.full
        for opening in proof.openings:
            malformed = replace(opening, position=Position((), ()))
            changed = tuple(malformed if op is opening else op for op in proof.openings)
            assert not verify(p, root, key, replace(proof, openings=changed))[0]
            checked['malformed_positions_rejected'] += 1
    assert checked['future_full_chunk_rejected_at_old_tail']
    return dict(checked)


def scenario(b, t, seed, rounds):
    p, rng, expected, images = Profile(b, t), random.Random(seed), {}, [{}]
    pending = Pending(p)
    # Fill to the ordinary threshold; then model incoming batches and t deletions.
    next_key, next_row = 2, 1
    for step in range(rounds):
        incoming = 1 if step % 5 == 0 else t
        operations, chosen = [], set()
        for _ in range(incoming):
            reuse = expected and rng.randrange(3) == 0
            options = [key for key in expected if key not in chosen]
            if reuse and options:
                key = rng.choice(options)
            else:
                key, next_key = next_key, next_key+2
            operations.append((key, next_row))
            chosen.add(key)
            expected[key] = next_row
            next_row += 1
        if len(expected) > 2*b*t:
            victims = rng.sample(sorted(expected), t)
            for key in victims:
                operations.append((key, None))
                del expected[key]
        pending.receive(operations)
        images.append(expected.copy())
    # Empty the map through reused/deleted slots; empty-map absence is legal.
    while expected:
        victims = sorted(expected)[:2*t]
        pending.receive([(key, None) for key in victims])
        for key in victims:
            del expected[key]
        images.append(expected.copy())
    before = (pending.ledger.calls, len(pending.checkpoints), pending.selectors,
              pending.order.index, tuple(pending.values))
    invalid = ([(-1, 1)], [(True, 1)], [(p.limit, 1)], [(2, -1)],
               [(2, True)], [(2, p.limit)], [(2, None)], [], [(1, 1)]*(2*t+1))
    for operations in invalid:
        try:
            pending.receive(operations)
            raise AssertionError('invalid receive accepted')
        except ValueError:
            pass
        assert before == (pending.ledger.calls, len(pending.checkpoints), pending.selectors,
                          pending.order.index, tuple(pending.values))
    archive = pending.detach()
    stats, total_hashes, total_bytes = dict(pending.events), pending.ledger.calls, pending.ledger.bytes
    maximum_input, initial = pending.ledger.maximum, pending.initial_hashes
    # No mutable current order, predecessor, field array or page state survives.
    del pending
    counts = Counter(invalid_receives_rejected=len(invalid))
    for checkpoint, expected in enumerate(images):
        keys = sorted(expected)
        tests = {0, 1, next_key+1}
        if keys:
            for key in (keys[0], keys[-1], keys[len(keys)//2], rng.choice(keys)):
                tests.update((key, key-1, key+1))
        for key in sorted(tests):
            proof = archive.query(checkpoint, key)
            root = archive.checkpoints[checkpoint][0]
            assert verify(p, root, key, proof) == (True, expected.get(key))
            counts['detached_old_queries'] += 1
            counts['hits' if key in expected else 'absences'] += 1
            mutate_proof(p, root, key, proof, counts)
            body_count = 1
            for opening in proof.openings:
                body_count += 1
                if opening.position:
                    body_count += len(opening.position.lists)+len(opening.position.trees)
            assert body_count <= 3+2*(2*(5*b+1).bit_length()+2)
            counts['max_query_bodies'] = max(counts['max_query_bodies'], body_count)
    return {'fanout': b, 'packing': t, 'seed': seed, 'physical_slots': p.p,
            'physical_word_bits': p.word_bytes*8, 'model_digest_bits': p.digest_bytes*8,
            'initial_hashes': initial, 'hashes': total_hashes, 'hash_input_bytes': total_bytes,
            'max_hash_body_bytes': maximum_input, 'events': stats, 'checks': dict(counts),
            'old_search_probes': archive.probes}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path)
    parser.add_argument('--rounds', type=int, default=80)
    args = parser.parse_args()
    controls = check_controls()
    boundaries = check_boundaries()
    cases = [scenario(b, t, seed, args.rounds)
             for b in (2, 4) for t in (1, 2, 4) for seed in (7, 71)]
    checks, events = Counter(), Counter()
    for case in cases:
        for key, value in case['checks'].items():
            if key.startswith('max_'):
                checks[key] = max(checks[key], value)
            else:
                checks[key] += value
        for key, value in case['events'].items():
            if key.startswith('max_'):
                events[key] = max(events[key], value)
            else:
                events[key] += value
    assert checks['tail_openings'] and checks['full_chunk_openings']
    assert events['deletions'] and events['nonsequential_holes'] and events['page_cycles']
    result = {'scope': 'local packed-map correctness only; no timing, native predecessor, global tree or security parameters',
              'source_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'control_checks': controls, 'boundaries': boundaries,
              'cases': len(cases), 'checks': dict(checks),
              'events': dict(events), 'fixtures': cases}
    if args.out:
        args.out.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps({key: value for key, value in result.items() if key != 'fixtures'}, indent=2))


if __name__ == '__main__':
    main()
