#!/usr/bin/env python3
"""Check bounded hash work using selector migration and split views.

Retains original roots and uses actual typed skew-page hashes. Sorted keys,
finger dictionaries and sparse private RAM are correctness models, not a
native predecessor/allocator implementation. No timings, complete raw-log
integration, arbitrary-root guarantee or concrete security claim is supplied.
"""

import argparse
import ast
from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass, replace
import hashlib
import inspect
import json
from pathlib import Path
import random
import textwrap
from unittest.mock import patch

import check_selector_tree as base
from check_selector_basic_controls import broadcast
from check_skew_page_authentication import NIL, HashLedger, SkewArchive, digest, uints, verify_position


COPY_RATE = 4
HEADER_TAG = b'realtime-selector-v1'


@dataclass(frozen=True)
class Geometry:
    lane: int
    shift: int
    mask: int
    ordinal_bits: int
    ordinal_mask: int
    ordinal_word: int
    guards: int

    def capacity_guards(self, capacity):
        return self.guards & ((1 << (capacity << self.shift))-1)


def geometry(maximum):
    ordinal_bits = (2*maximum-1).bit_length()
    lane, shift = 1, 0
    while lane < ordinal_bits+2:
        lane <<= 1
        shift += 1
    provisional = Geometry(lane, shift, (1 << lane)-1, ordinal_bits,
                           (1 << ordinal_bits)-1, 0, 0)
    ordinals, _ = broadcast(provisional.ordinal_mask, maximum, provisional)
    guards, _ = broadcast(1 << (lane-1), maximum, provisional)
    assert maximum << shift <= base.PACK_BYTES*8
    return replace(provisional, ordinal_word=ordinals, guards=guards)


# Explicit finite cold profile table; not an arbitrary gather/index primitive.
GEOMETRY = {capacity: geometry(capacity) for capacity in (8, 16, 32)}


class BroadcastTable:
    def __init__(self, degree, g, events):
        self.degree, self.g, self.events = degree, g, events
        self.unit = g.guards >> (g.lane-1)
        self.count = self.capacity = 2
        self.current = {0: 0, 1: self.unit}
        self.old, self.old_limit, self.cursor = None, 0, 0
        self.retired = None
        self.reserved = 2
        self.events['broadcast_table_reserved_cells'] += 2

    def _read(self, rank):
        assert 0 <= rank < self.count
        if self.old is not None and self.cursor <= rank < self.old_limit:
            return self.old[rank]
        return self.current[rank]

    def extend(self, distinct):
        target = min(distinct, self.degree)
        if self.count <= target:
            assert self.count == target  # At most one new row this update.
            if self.count == self.capacity:
                assert self.old is None, 'table copy did not finish before growth'
                self.old, self.old_limit = self.current, self.capacity
                self.retired = self.old, self.old_limit, self.retired
                self.current, self.cursor = {}, 0
                self.capacity <<= 1
                self.reserved += self.capacity
                self.events['broadcast_table_reserved_cells'] += self.capacity
            self.current[self.count] = self._read(self.count-1)+self.unit
            self.count += 1
            self.events['broadcast_table_word_appends'] += 1
            if self.old is not None:
                self.current[self.cursor] = self.old[self.cursor]
                self.cursor += 1
                self.events['broadcast_table_copy_steps'] += 1
                if self.cursor == self.old_limit:
                    self.old = None  # Retired link retains it; no bulk deletion.

    def get(self, rank, capacity):
        self.events['broadcast_table_lookups'] += 1
        return self._read(rank) & ((1 << (capacity << self.g.shift))-1)

    def audit(self, distinct):
        assert self.count == min(distinct, self.degree)+1
        assert self.reserved < 4*self.count
        reserve, link = self.capacity, self.retired
        while link is not None:
            old, capacity, link = link
            assert len(old) == capacity
            reserve += capacity
        assert reserve == self.reserved
        for rank in range(self.count):
            word = self._read(rank)
            scalar = sum(rank << (slot*self.g.lane) for slot in range(2*self.degree))
            assert word == scalar


class Order:
    def __init__(self, capacity, g, events, table):
        self.capacity, self.g, self.events, self.table = capacity, g, events, table
        self.index = self.inverse = self.active = self.count = 0
        self.free_word, self.free_used, self.free_count = None, 0, 0
        self.next_slot = 0

    def occupied(self, slot):
        return bool(self.active & (1 << ((slot << self.g.shift)+self.g.lane-1)))

    def slot(self, rank):
        assert 0 <= rank < self.count
        return (self.index >> (rank << self.g.shift)) & self.g.mask

    def rank(self, slot):
        assert self.occupied(slot)
        return (self.inverse >> (slot << self.g.shift)) & self.g.mask

    def insert(self, rank):
        assert 0 <= rank <= self.count < self.capacity
        g = self.g
        if self.free_word is None:
            slot = self.next_slot
            self.next_slot += 1
            self.events['range_slot_allocations'] += 1
        else:
            assert self.free_used < self.free_count
            slot = (self.free_word >> (self.free_used << g.shift)) & g.mask
            self.free_used += 1
            self.events['opposite_slice_slot_allocations'] += 1
        assert slot < self.capacity
        assert not self.occupied(slot)
        self.events['hole_slot_insertions'] += slot != self.count
        if rank < self.count:
            threshold = self.table.get(rank, self.capacity)
            increment = ((self.inverse | g.capacity_guards(self.capacity))-threshold) & self.active
            self.inverse += increment >> (g.lane-1)
        offset = slot << g.shift
        self.inverse = (self.inverse & ~(g.mask << offset)) | (rank << offset)
        self.active |= 1 << (offset+g.lane-1)
        offset = rank << g.shift
        low = (1 << offset)-1
        self.index = (self.index & low) | (slot << offset) | ((self.index & ~low) << g.lane)
        self.count += 1
        return slot

    def split(self, cut):
        assert 0 < cut < self.count
        g = self.g
        threshold = self.table.get(cut, self.capacity)
        difference = (self.inverse | g.capacity_guards(self.capacity))-threshold
        right_active = difference & self.active
        left = Order(self.capacity, g, self.events, self.table)
        right = Order(self.capacity, g, self.events, self.table)
        left.count, right.count = cut, self.count-cut
        left.index = self.index & ((1 << (cut << g.shift))-1)
        right.index = self.index >> (cut << g.shift)
        left.inverse = self.inverse
        right.inverse = difference & ~g.capacity_guards(self.capacity)
        left.active, right.active = self.active ^ right_active, right_active
        left.free_word, left.free_count = right.index, right.count
        right.free_word, right.free_count = left.index, left.count
        return left, right

    def grown(self):
        result = Order(self.capacity << 1, self.g, self.events, self.table)
        result.index, result.inverse = self.index, self.inverse
        result.active, result.count = self.active, self.count
        result.next_slot = self.capacity
        return result

    def audit(self):
        slots = [self.slot(r) for r in range(self.count)]
        assert len(set(slots)) == self.count
        assert all(0 <= s < self.capacity for s in slots)
        assert self.active == sum(1 << ((s << self.g.shift)+self.g.lane-1) for s in slots)
        assert [self.rank(s) for s in slots] == list(range(self.count))
        assert self.index >> (self.count << self.g.shift) == 0
        if self.free_word is None:
            remaining = list(range(self.next_slot, self.capacity))
        else:
            remaining = [(self.free_word >> (r << self.g.shift)) & self.g.mask
                         for r in range(self.free_used, self.free_count)]
        assert len(remaining) == len(set(remaining))
        assert all(0 <= s < self.capacity and not self.occupied(s) for s in remaining)
        assert len(remaining) >= max(0, (self.capacity >> 1)+1-self.count)


@dataclass(frozen=True)
class Page:
    owner: int
    page: int
    prefix: int
    root: bytes

    def encode(self):
        return uints(self.owner, self.page, self.prefix)+self.root


@dataclass(frozen=True)
class Header:
    hid: int
    node: int
    maximum: int
    capacity: int
    level: int
    lo: int
    hi: int
    count: int
    index: int
    selectors: int
    pages: tuple
    hashed: bytes = b''

    def encode(self):
        return (uints(self.hid, self.node, self.maximum, self.capacity, self.level,
                      self.lo, self.hi, self.count, len(self.pages))+
                self.index.to_bytes(base.PACK_BYTES, 'big')+
                self.selectors.to_bytes(base.PACK_BYTES, 'big')+
                b''.join(p.encode() for p in self.pages))

    def slot(self, rank):
        g = GEOMETRY[self.maximum]
        return (self.index >> (rank << g.shift)) & g.mask

    def location(self, slot):
        g = GEOMETRY[self.maximum]
        value = (self.selectors >> (slot << g.shift)) & g.mask
        return value >> g.ordinal_bits, value & g.ordinal_mask


class Node:
    def __init__(self, nid, level, lo, hi, order):
        self.nid, self.level, self.lo, self.hi = nid, level, lo, hi
        self.order, self.capacity = order, order.capacity
        self.parent = self.parent_slot = None
        # Sparse dictionary represents uninitialized direct-address RAM cells.
        # Reserving capacity is counted separately; no capacity-sized zero fill.
        self.own, self.initialized, self.shadow = {}, 0, None
        self.sources, self.fresh, self.cursor, self.selectors = (), None, 0, 0
        self.hid, self.redirect = None, None

    def current(self, slot):
        if not self.order.occupied(slot):
            return None
        if self.initialized & (1 << slot):
            return self.own[slot]
        assert self.shadow is not None and self.shadow.shadow is None
        return self.shadow.own[slot]


class Index:
    query = base.Index.query
    _branch = base.Index._branch

    def __init__(self, degree):
        assert degree in (4, 8, 16)
        self.degree, self.maximum = degree, degree << 1
        self.g, self.ledger, self.events = GEOMETRY[self.maximum], HashLedger(), Counter()
        self.table = BroadcastTable(degree, self.g, self.events)
        self.nodes, self.pages, self.headers, self.roots = [], [], [], []
        self.keys, self.fingers, self.operation_costs = [0], {}, []
        self.root = self._base(0, 0, base.LIMIT, 2, [base.Leaf(0, 0)])
        self.roots.append(self.root.hid)

    def _node(self, level, lo, hi, order):
        node = Node(len(self.nodes), level, lo, hi, order)
        self.nodes.append(node)
        self.events['reserved_private_cells'] += node.capacity
        return node

    def _page(self):
        number = len(self.pages)
        self.pages.append(SkewArchive(self.ledger))
        return number

    def _descriptor(self, node):
        page = self.pages[node.fresh]
        return Page(node.nid, node.fresh, len(page.entries),
                    page.heads[-1].hashed if page.entries else NIL)

    def _select(self, node, slot, code, ordinal):
        assert ordinal < (node.capacity << 1)
        offset = slot << self.g.shift
        value = (code << self.g.ordinal_bits) | ordinal
        node.selectors = (node.selectors & ~(self.g.mask << offset)) | (value << offset)

    def _append(self, node, slot, payload):
        page = self.pages[node.fresh]
        ordinal = len(page.entries)
        page.append(base.Field(node.nid, node.fresh, ordinal, slot, payload))
        self._select(node, slot, len(node.sources), ordinal)
        self.events['entries'] += 1

    def _emit(self, node):
        h = Header(len(self.headers), node.nid, self.maximum, node.capacity,
                   node.level, node.lo, node.hi, node.order.count, node.order.index,
                   node.selectors, node.sources+(self._descriptor(node),))
        assert len(h.pages) in (2, 3)
        h = replace(h, hashed=self.ledger.hash(HEADER_TAG, h.encode()))
        self.headers.append(h)
        node.hid = h.hid
        self.events['headers'] += 1
        self.events['three_descriptor_headers'] += len(h.pages) == 3

    def _fix_finger(self, node, slot, payload):
        if isinstance(payload, base.Leaf):
            self.fingers[payload.key] = node.nid, slot
        elif isinstance(payload, base.Branch):
            child = self.nodes[payload.child_node]
            assert child.redirect is None
            child.parent, child.parent_slot = node.nid, slot
        elif payload is not None:
            raise AssertionError('unknown field type')

    def _base(self, level, lo, hi, capacity, items):
        assert capacity in (2, 4)  # Every scanned construction is constant sized.
        node = self._node(level, lo, hi, Order(capacity, self.g, self.events, self.table))
        for rank, item in enumerate(items):
            slot = node.order.insert(rank)
            node.own[slot] = item
            self._fix_finger(node, slot, item)
        node.fresh = self._page()
        for slot in range(capacity):
            node.own.setdefault(slot, None)
            self._append(node, slot, node.own[slot])
        node.initialized = (1 << capacity)-1
        node.sources = (self._descriptor(node),)
        node.fresh = self._page()
        self.events['constant_base_entries'] += capacity
        self._emit(node)
        return node

    def _view(self, source, order, lo, hi):
        assert source.shadow is None
        assert source.initialized == (1 << source.capacity)-1
        h = self.headers[source.hid]
        assert len(h.pages) == 2
        node = self._node(source.level, lo, hi, order)
        node.sources, node.selectors, node.shadow = h.pages, h.selectors, source
        node.parent, node.parent_slot = source.parent, source.parent_slot
        node.fresh = self._page()
        self.events['views_started'] += 1
        self._emit(node)
        return node

    def _resolve(self, nid, slot):
        node = self.nodes[nid]
        if node.redirect is None:
            return node
        left, right, right_mask = node.redirect
        bit = 1 << ((slot << self.g.shift)+self.g.lane-1)
        node = self.nodes[right if right is not None and right_mask & bit else left]
        assert node.redirect is None, 'more than one stale-finger redirect'
        self.events['one_hop_resolutions'] += 1
        return node

    def _edit(self, node, slot, payload):
        assert node.redirect is None and node.order.occupied(slot)
        node.own[slot], node.initialized = payload, node.initialized | (1 << slot)
        self._fix_finger(node, slot, payload)
        self._append(node, slot, payload)
        self.events['field_edits'] += 1
        stop = min(node.capacity, node.cursor+COPY_RATE)
        for position in range(node.cursor, stop):
            value = node.current(position)
            node.own[position] = value
            node.initialized |= 1 << position
            self._fix_finger(node, position, value)
            self._append(node, position, value)
            self.events['migrated_slots'] += 1
        node.cursor = stop
        if stop == node.capacity:
            self.events['views_completed'] += node.shadow is not None
            self.events['page_cycles_completed'] += 1
            node.shadow = None
            assert node.initialized == (1 << node.capacity)-1
            node.sources = (self._descriptor(node),)
            node.selectors &= self.g.ordinal_word
            node.fresh, node.cursor = self._page(), 0
        self._emit(node)

    def _overflow(self, node):
        assert node.order.count == (node.capacity >> 1)+1
        assert node.shadow is None, 'migration missed the next-split deadline'
        if node.capacity < self.maximum:
            assert node.parent is None
            grown = self._view(node, node.order.grown(), node.lo, node.hi)
            node.redirect = grown.nid, None, 0
            self.events['root_resizes'] += 1
            return grown, None
        cut = node.order.count >> 1
        boundary = node.current(node.order.slot(cut))
        fence = boundary.key if node.level == 0 else boundary.lo
        left_order, right_order = node.order.split(cut)
        left = self._view(node, left_order, node.lo, fence)
        right = self._view(node, right_order, fence, node.hi)
        node.redirect = left.nid, right.nid, right_order.active
        self.events['splits'] += 1
        return left, right

    def _insert(self, node, rank, payload):
        slot = node.order.insert(rank)
        self._edit(node, slot, payload)
        if node.order.count > node.capacity >> 1:
            return self._overflow(node)
        return node, None

    def set(self, key, value):
        assert 0 < key < base.LIMIT
        before, old_level = self.ledger.calls, self.root.level
        # Explicit current-predecessor and finger-dictionary correctness oracles.
        rank = bisect_left(self.keys, key)
        exists = rank < len(self.keys) and self.keys[rank] == key
        predecessor = key if exists else self.keys[rank-1]
        nid, slot = self.fingers[predecessor]
        node = self._resolve(nid, slot)
        assert node.lo <= key < node.hi
        if exists:
            self._edit(node, slot, base.Leaf(key, value))
            left, right = node, None
        else:
            self.table.extend(len(self.keys)+1)
            left, right = self._insert(node, node.order.rank(slot)+1, base.Leaf(key, value))
            self.keys.insert(rank, key)
        while left.parent is not None:
            parent_slot = left.parent_slot
            parent = self._resolve(left.parent, parent_slot)
            self._edit(parent, parent_slot, self._branch(left))
            if right is None:
                left = parent
            else:
                left, right = self._insert(parent, parent.order.rank(parent_slot)+1,
                                           self._branch(right))
        if right is not None:
            left = self._base(left.level+1, 0, base.LIMIT, 4,
                              [self._branch(left), self._branch(right)])
            self.events['root_grows'] += 1
        self.root = left
        self.roots.append(left.hid)
        delta = self.ledger.calls-before
        bound = 34*(old_level+1)+13
        assert delta <= bound, (delta, bound, old_level)
        self.operation_costs.append({'old_level': old_level, 'hashes': delta, 'bound': bound})
        self.events['assignments'] += 1

    def _field(self, header, rank):
        code, ordinal = header.location(header.slot(rank))
        return self.pages[header.pages[code].page].entries[ordinal]

    def _open(self, header, rank):
        slot = header.slot(rank)
        code, ordinal = header.location(slot)
        descriptor = header.pages[code]
        archive = self.pages[descriptor.page]
        return base.Opening(header, rank, archive.entries[ordinal],
                            archive.prove(descriptor.prefix, ordinal))

    def audit(self, expected):
        seen, got = set(), {}
        self.table.audit(len(expected))

        def visit(node):
            assert node.redirect is None and node.nid not in seen
            seen.add(node.nid)
            node.order.audit()
            h = self.headers[node.hid]
            assert 1 <= node.order.count <= node.capacity >> 1
            assert (h.index, h.selectors, h.count) == (node.order.index, node.selectors, node.order.count)
            assert len(h.pages) == (3 if node.shadow is not None else 2)
            assert all(p.prefix <= 2*node.capacity for p in h.pages)
            if node.parent is not None:
                assert node.capacity == self.maximum and node.order.count >= self.degree//2
            if node.shadow is not None:
                assert node.shadow.redirect is not None and node.shadow.shadow is None
                assert node.shadow.initialized == (1 << node.shadow.capacity)-1
            else:
                assert node.initialized == (1 << node.capacity)-1
            items = []
            for rank in range(node.order.count):
                slot = node.order.slot(rank)
                value = node.current(slot)
                assert self._field(h, rank).payload == value
                items.append(value)
                if node.level == 0:
                    assert isinstance(value, base.Leaf) and value.key not in got
                    assert node.lo <= value.key < node.hi
                    nid, pointed = self.fingers[value.key]
                    assert pointed == slot and self._resolve(nid, pointed) is node
                    got[value.key] = value.value
                else:
                    assert isinstance(value, base.Branch)
                    child = self.nodes[value.child_node]
                    assert child.redirect is None and child.level == node.level-1
                    assert value == self._branch(child)
                    assert child.parent_slot == slot and self._resolve(child.parent, slot) is node
                    visit(child)
            if node.level == 0:
                assert items[0].key == node.lo
                assert [x.key for x in items] == sorted(x.key for x in items)
            else:
                assert items[0].lo == node.lo and items[-1].hi == node.hi
                assert all(a.hi == b.lo for a, b in zip(items, items[1:]))

        assert self.root.parent is None
        assert (self.root.lo, self.root.hi) == (0, base.LIMIT)
        visit(self.root)
        assert seen == {n.nid for n in self.nodes if n.redirect is None}
        assert got == expected and self.keys == sorted(expected)
        entries = sum(len(page.entries) for page in self.pages)
        assert entries == self.events['entries']
        assert self.ledger.calls == 3*entries+len(self.headers)
        assert self.events['migrated_slots'] <= COPY_RATE*self.events['field_edits']
        assert sum(len(node.own) for node in self.nodes) <= self.events['reserved_private_cells']
        assert self.events['reserved_private_cells'] <= 32*len(expected)


def bounded(opening):
    h = opening.header
    if type(h) is not Header or type(h.maximum) is not int or h.maximum not in GEOMETRY:
        return False
    values = (h.hid, h.node, h.capacity, h.level, h.lo, h.hi, h.count)
    if any(type(x) is not int or not 0 <= x < (1 << 64) for x in values):
        return False
    if (not 2 <= h.capacity <= h.maximum or h.capacity & (h.capacity-1) or
            not 1 <= h.count <= h.capacity >> 1 or h.level > 32 or
            not 0 <= h.lo < h.hi <= base.LIMIT):
        return False
    if type(opening.rank) is not int or not 0 <= opening.rank < h.count:
        return False
    g = GEOMETRY[h.maximum]
    if any(type(x) is not int or not 0 <= x < (1 << (h.capacity << g.shift))
           for x in (h.index, h.selectors)):
        return False
    if h.index >> (h.count << g.shift) or type(h.pages) is not tuple or len(h.pages) not in (2, 3):
        return False
    for p in h.pages:
        if type(p) is not Page or any(type(x) is not int or not 0 <= x < (1 << 64)
                                      for x in (p.owner, p.page, p.prefix)):
            return False
        if p.prefix > (h.capacity << 1) or type(p.root) is not bytes or len(p.root) != 32:
            return False
        if p.prefix == 0 and p.root != NIL:
            return False
    slot = h.slot(opening.rank)
    if not 0 <= slot < h.capacity:
        return False
    code, ordinal = h.location(slot)
    return code < len(h.pages) and ordinal < h.pages[code].prefix


def open_field(expected, opening):
    if not bounded(opening):
        return None
    h, field = opening.header, opening.entry
    if digest(HEADER_TAG, h.encode()) != expected:
        return None
    slot = h.slot(opening.rank)
    code, ordinal = h.location(slot)
    p = h.pages[code]
    if (field.node, field.page, field.ordinal, field.slot) != (p.owner, p.page, ordinal, slot):
        return None
    if not verify_position(p.root, p.prefix, ordinal, field, opening.position):
        return None
    return field.payload


def verify(root, key, proof):
    if (type(root) is not bytes or len(root) != 32 or
            type(proof) is not base.QueryProof or type(proof.path) is not tuple or
            type(proof.leaf) is not tuple or len(proof.path) > 32 or
            not 1 <= len(proof.leaf) <= 2):
        return False, None
    if any(not bounded(x) for x in proof.path+proof.leaf):
        return False, None
    return base.verify(root, key, proof, field_verifier=open_field)


def scenario(degree, pattern):
    rng = random.Random(15112028)
    keys = [3*i+2 for i in range(160)]
    if pattern == 'descending':
        keys.reverse()
    elif pattern == 'random':
        rng.shuffle(keys)
    index, expected = Index(degree), {0: 0}
    snapshots = [(index.root.hid, dict(expected))]
    for i, key in enumerate(keys):
        expected[key] = i+1
        index.set(key, i+1)
        index.audit(expected)
        snapshots.append((index.root.hid, dict(expected)))
    for i in range(96):
        key = keys[0] if i % 3 else rng.choice(keys)
        expected[key] = 161+i
        index.set(key, 161+i)
        index.audit(expected)
        snapshots.append((index.root.hid, dict(expected)))
    queries = rejected = 0
    for hid, oracle in snapshots:
        root = index.headers[hid].hashed
        requests = [0, 1, 2, 3, 4, 7, 15, 30, 100, 200, 300, 481, base.LIMIT-1]
        requests.extend(rng.sample(list(oracle), min(8, len(oracle))))
        for key in requests:
            proof = index.query(hid, key)
            assert verify(root, key, proof) == (True, oracle.get(key))
            first = proof.leaf[0]
            changed = replace(first, entry=replace(first.entry,
                              payload=replace(first.entry.payload, value=999999)))
            assert not verify(root, key, replace(proof, leaf=(changed,)+proof.leaf[1:]))[0]
            rejected += 1
            if first.header.count > 1:
                changed = replace(first, rank=(first.rank+1) % first.header.count)
                assert not verify(root, key, replace(proof, leaf=(changed,)+proof.leaf[1:]))[0]
                rejected += 1
            if hid != index.root.hid:
                assert not verify(index.headers[index.root.hid].hashed, key, proof)[0]
                rejected += 1
            queries += 1
    adjacency = 0
    for node in index.nodes:
        if node.redirect is None and node.level == 0 and node.order.count >= 3:
            h = index.headers[node.hid]
            key = index._field(h, 1).payload.key
            proof = index.query(index.root.hid, key)
            forged = replace(proof, leaf=(index._open(h, 0), index._open(h, 2)))
            assert not verify(index.headers[index.root.hid].hashed, key, forged)[0]
            adjacency += 1
    assert adjacency and index.events['splits'] and index.events['views_completed']
    assert index.events['hole_slot_insertions'] and index.events['three_descriptor_headers']
    return {'degree': degree, 'pattern': pattern, 'historical_queries': queries,
            'tampered_or_wrong_root_rejections': rejected, 'adjacency_rejections': adjacency,
            'hash_calls': index.ledger.calls, 'hash_input_bytes': index.ledger.input_bytes,
            'root_level': index.root.level, 'events': dict(index.events),
            'operation_costs': index.operation_costs}


def check_descriptor_boundaries():
    index = Index(4)
    for key in (2, 5, 8, 11, 14, 17):
        index.set(key, key+1)
    root = index.headers[index.root.hid].hashed
    proof = index.query(index.root.hid, 2)
    assert verify(root, 2, proof) == (True, 3)
    first, bad = proof.leaf[0], []
    h = first.header
    g = GEOMETRY[h.maximum]
    slot = h.slot(first.rank)
    offset = slot << g.shift
    invalid_code = ((h.selectors & ~(g.mask << offset)) |
                    ((3 << g.ordinal_bits) << offset))
    for altered in (replace(h, selectors=invalid_code), replace(h, selectors=-1),
                    replace(h, index=1 << (h.capacity << g.shift)),
                    replace(h, count=0), replace(h, pages=h.pages+(h.pages[0], h.pages[0])),
                    replace(h, pages=(replace(h.pages[0], prefix=2*h.capacity+1),)+h.pages[1:])):
        bad.append(replace(proof, leaf=(replace(first, header=altered),)+proof.leaf[1:]))
    with patch.object(Header, 'encode', side_effect=AssertionError('encoded before control bounds')):
        for attack in bad:
            assert verify(root, 2, attack) == (False, None)
    # Recompute a new local header digest to isolate descriptor-entry binding.
    # This is not a claim of source correctness for adversarial new roots.
    code, ordinal = h.location(slot)
    for name in ('owner', 'page'):
        pages = list(h.pages)
        pages[code] = replace(pages[code], **{name: getattr(pages[code], name)+1})
        changed = replace(h, pages=tuple(pages))
        expected = digest(HEADER_TAG, changed.encode())
        assert open_field(expected, replace(first, header=changed)) is None
    changed_field = replace(first.entry, ordinal=ordinal+1)
    assert open_field(h.hashed, replace(first, entry=changed_field)) is None
    return {'prehash_rejections': len(bad), 'descriptor_entry_binding_rejections': 3}


def check_control_syntax():
    """Only these controls; cold profiles, audits, hash backend and oracles excluded."""
    functions = [BroadcastTable.extend, BroadcastTable.get, BroadcastTable._read, Order.insert,
                 Order.split, Order.grown, Order.rank, Order.slot, Order.occupied]
    for function in functions:
        tree = ast.parse(textwrap.dedent(inspect.getsource(function)))
        for node in ast.walk(tree):
            assert not isinstance(node, (ast.For, ast.While, ast.ListComp, ast.GeneratorExp))
            assert not isinstance(node, (ast.Mult, ast.Div, ast.FloorDiv, ast.Mod, ast.Pow))
            assert not isinstance(node, ast.Attribute) or node.attr not in ('bit_length', 'bit_count')
    return len(functions)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('Run without -O; assertions implement this diagnostic.')
    syntax = check_control_syntax()
    boundaries = check_descriptor_boundaries()
    scenarios = [scenario(b, pattern) for b in (4, 8, 16)
                 for pattern in ('ascending', 'descending', 'random')]
    sources = [Path(__file__), Path(base.__file__),
               Path(__file__).with_name('check_selector_basic_controls.py'),
               Path(__file__).with_name('check_skew_page_authentication.py')]
    result = {'scope': 'certified-root migration and hash-count diagnostic; private predecessor, finger dictionary and RAM are explicit models; no timings',
              'source_sha256': {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
              'boundaries': boundaries, 'copy_rate': COPY_RATE,
              'loop_free_control_methods_checked': syntax, 'scenarios': scenarios}
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps({'passed': True, 'scenarios': len(scenarios),
                      'historical_queries': sum(x['historical_queries'] for x in scenarios),
                      'rejected': sum(x['tampered_or_wrong_root_rejections']+
                                      x['adjacency_rejections'] for x in scenarios),
                      'per_assignment_hash_bounds_checked': sum(len(x['operation_costs']) for x in scenarios),
                      'boundaries': boundaries}))


if __name__ == '__main__':
    main()
