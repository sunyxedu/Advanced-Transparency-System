#!/usr/bin/env python3
"""Integrated historical selector-tree correctness/counted-hash diagnostic.

Uses typed skew-page commitments and actual B+ splits. A sorted-list locator
is an explicit correctness oracle, NOT the current fusion-tree algorithm or
its CPU bound. Retains every root; does not implement reclamation, raw record
projection, counted histories, signing, durability, or performance benchmarks.
"""

import argparse
from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass, replace
import hashlib
import itertools
import json
from pathlib import Path
import random

from check_skew_page_authentication import (
    HashLedger, SkewArchive, digest, uints, verify_position,
)


LIMIT = 1 << 32
PACK_BYTES = 32


class Order:
    def __init__(self, capacity):
        self.b = capacity
        self.lane = capacity.bit_length()+1
        self.g = sum(1 << (i*self.lane) for i in range(capacity))
        self.guard = self.g << (self.lane-1)
        self.index, self.inverse, self.count = 0, capacity*self.g, 0
        assert capacity*self.lane <= PACK_BYTES*8

    def ge(self, threshold):
        return ((self.inverse | self.guard)-threshold*self.g) & self.guard

    def slot(self, rank):
        assert 0 <= rank < self.count
        return (self.index >> (rank*self.lane)) & ((1 << self.lane)-1)

    def rank(self, slot):
        assert 0 <= slot < self.count
        return (self.inverse >> (slot*self.lane)) & ((1 << self.lane)-1)

    def insert(self, rank):
        assert 0 <= rank <= self.count < self.b
        slot = self.count
        increment = (self.ge(rank) & ~self.ge(self.b)) >> (self.lane-1)
        self.inverse += increment
        mask = ((1 << self.lane)-1) << (slot*self.lane)
        self.inverse = (self.inverse & ~mask) | (rank << (slot*self.lane))
        low = (1 << (rank*self.lane))-1
        self.index = (self.index & low) | (slot << (rank*self.lane)) | ((self.index & ~low) << self.lane)
        self.count += 1
        return slot

    def audit(self):
        slots = [self.slot(r) for r in range(self.count)]
        assert sorted(slots) == list(range(self.count))
        assert self.index >> (self.count*self.lane) == 0
        for slot in range(self.b):
            rank = (self.inverse >> (slot*self.lane)) & ((1 << self.lane)-1)
            assert rank == (slots.index(slot) if slot < self.count else self.b)


@dataclass(frozen=True)
class Leaf:
    key: int
    value: int

    def encode(self):
        return b'L'+uints(self.key, self.value)


@dataclass(frozen=True)
class Branch:
    lo: int
    hi: int
    child_node: int
    child_header: int
    child_hash: bytes

    def encode(self):
        return b'B'+uints(self.lo, self.hi, self.child_node, self.child_header)+self.child_hash


@dataclass(frozen=True)
class Field:
    node: int
    page: int
    ordinal: int
    slot: int
    payload: object

    def encode(self):
        body = b'E' if self.payload is None else self.payload.encode()
        return b'typed-index-field\x00'+uints(self.node, self.page, self.ordinal, self.slot)+body


@dataclass(frozen=True)
class Header:
    hid: int
    node: int
    page: int
    b: int
    prefix: int
    level: int
    lo: int
    hi: int
    count: int
    index: int
    selectors: int
    root: bytes
    hashed: bytes = b''

    def encode(self):
        return (uints(self.hid, self.node, self.page, self.b, self.prefix,
                      self.level, self.lo, self.hi, self.count)+
                self.index.to_bytes(PACK_BYTES, 'big')+
                self.selectors.to_bytes(PACK_BYTES, 'big')+self.root)

    def slot(self, rank):
        lane = self.b.bit_length()+1
        return (self.index >> (rank*lane)) & ((1 << lane)-1)

    def selected(self, slot):
        bits = (2*self.b-1).bit_length()
        return (self.selectors >> (slot*bits)) & (2*self.b-1)

    @staticmethod
    def initial_selectors(capacity):
        bits = (2*capacity-1).bit_length()
        return sum(i << (i*bits) for i in range(capacity))

    @staticmethod
    def replace_selector(capacity, selectors, slot, ordinal):
        bits = (2*capacity-1).bit_length()
        mask = (2*capacity-1) << (slot*bits)
        return (selectors & ~mask) | (ordinal << (slot*bits))


class Node:
    def __init__(self, nid, level):
        self.nid, self.level = nid, level
        self.parent = self.parent_slot = None
        self.b = self.lo = self.hi = self.page = self.hid = self.selectors = None
        self.fields = self.order = None


@dataclass(frozen=True)
class Opening:
    header: Header
    rank: int
    entry: Field
    position: object


@dataclass(frozen=True)
class QueryProof:
    path: tuple
    leaf: tuple


class Index:
    header_type = Header

    def __init__(self, degree):
        assert degree in (4, 8, 16)
        self.degree, self.ledger = degree, HashLedger()
        self.nodes, self.pages, self.headers, self.roots = [], [], [], []
        self.fingers, self.keys, self.events = {}, [0], Counter()
        self.root = self._create(0, 0, LIMIT, 2, [Leaf(0, 0)])
        self.roots.append(self.root.hid)

    def _make_order(self, capacity):
        return Order(capacity)

    def _emit(self, node):
        page = self.pages[node.page]
        h = self.header_type(len(self.headers), node.nid, node.page, node.b,
                   len(page.entries), node.level, node.lo, node.hi,
                   node.order.count, node.order.index, node.selectors,
                   page.heads[-1].hashed)
        h = replace(h, hashed=self.ledger.hash(b'index-header', h.encode()))
        self.headers.append(h)
        node.hid = h.hid
        self.events['headers'] += 1

    def _new_page(self, node):
        page = SkewArchive(self.ledger)
        node.page = len(self.pages)
        self.pages.append(page)
        node.selectors = self.header_type.initial_selectors(node.b)
        for slot, payload in enumerate(node.fields):
            page.append(Field(node.nid, node.page, slot, slot, payload))
        self.events['base_entries'] += node.b
        self._emit(node)

    def _rebase(self, node, lo, hi, capacity, items):
        assert 1 <= len(items) <= capacity
        node.lo, node.hi, node.b = lo, hi, capacity
        node.fields = list(items)+[None]*(capacity-len(items))
        node.order = self._make_order(capacity)
        for slot, item in enumerate(items):
            assert node.order.insert(slot) == slot
            if node.level == 0:
                assert isinstance(item, Leaf)
                self.fingers[item.key] = node.nid, slot
                self.events['finger_moves'] += 1
            else:
                child = self.nodes[item.child_node]
                child.parent, child.parent_slot = node.nid, slot
                self.events['parent_moves'] += 1
        self.events['repacked_fields'] += capacity
        self._new_page(node)

    def _create(self, level, lo, hi, capacity, items):
        node = Node(len(self.nodes), level)
        self.nodes.append(node)
        self._rebase(node, lo, hi, capacity, items)
        return node

    def _branch(self, node):
        h = self.headers[node.hid]
        return Branch(node.lo, node.hi, node.nid, h.hid, h.hashed)

    def _edit(self, node, slot, payload):
        assert 0 <= slot < node.b
        node.fields[slot] = payload
        page = self.pages[node.page]
        self.events['field_edits'] += 1
        if len(page.entries) == 2*node.b:
            self.events['rollovers'] += 1
            self.events['rollover_base_entries'] += node.b
            self._new_page(node)
            return
        ordinal = len(page.entries)
        page.append(Field(node.nid, node.page, ordinal, slot, payload))
        node.selectors = self.header_type.replace_selector(node.b, node.selectors,
                                                          slot, ordinal)
        self.events['edit_entries'] += 1
        self._emit(node)

    def _ordered(self, node):
        return [node.fields[node.order.slot(r)] for r in range(node.order.count)]

    def _overflow(self, node, items):
        assert len(items) == node.b+1
        if node.b < self.degree:
            assert node.parent is None
            self.events['root_resizes'] += 1
            self._rebase(node, node.lo, node.hi, min(2*node.b, self.degree), items)
            return None
        cut = len(items)//2
        fence = items[cut].key if node.level == 0 else items[cut].lo
        lo, hi = node.lo, node.hi
        self._rebase(node, lo, fence, self.degree, items[:cut])
        right = self._create(node.level, fence, hi, self.degree, items[cut:])
        self.events['splits'] += 1
        return right

    def _insert(self, node, rank, payload):
        if node.order.count == node.b:
            items = self._ordered(node)
            items.insert(rank, payload)
            return self._overflow(node, items)
        slot = node.order.insert(rank)
        self.events['packed_insertions'] += 1
        if node.level == 0:
            self.fingers[payload.key] = node.nid, slot
        else:
            child = self.nodes[payload.child_node]
            child.parent, child.parent_slot = node.nid, slot
        self._edit(node, slot, payload)
        return None

    def _replace_child(self, parent, slot, left, right):
        if right is None:
            self._edit(parent, slot, self._branch(left))
            return None
        rank = parent.order.rank(slot)
        if parent.order.count == parent.b:
            items = self._ordered(parent)
            items[rank:rank+1] = [self._branch(left), self._branch(right)]
            return self._overflow(parent, items)
        self._edit(parent, slot, self._branch(left))
        return self._insert(parent, rank+1, self._branch(right))

    def set(self, key, value):
        assert 0 < key < LIMIT
        # Deliberate oracle: bisect/list insertion is not fusion-tree work.
        position = bisect_left(self.keys, key)
        exists = position < len(self.keys) and self.keys[position] == key
        predecessor = key if exists else self.keys[position-1]
        nid, slot = self.fingers[predecessor]
        node = self.nodes[nid]
        assert node.lo <= key < node.hi
        self.events['locator_queries'] += 1
        if exists:
            self._edit(node, slot, Leaf(key, value))
            right = None
        else:
            right = self._insert(node, node.order.rank(slot)+1, Leaf(key, value))
            self.keys.insert(position, key)
        while node.parent is not None:
            parent = self.nodes[node.parent]
            slot = node.parent_slot
            right = self._replace_child(parent, slot, node, right)
            node = parent
        if right is not None:
            self.root = self._create(node.level+1, 0, LIMIT, 2,
                                     [self._branch(node), self._branch(right)])
            self.events['root_grows'] += 1
        else:
            self.root = node
        self.roots.append(self.root.hid)
        self.events['assignments'] += 1
        return self.root.hid

    def _field(self, header, rank):
        slot = header.slot(rank)
        return self.pages[header.page].entries[header.selected(slot)]

    def _open(self, header, rank):
        field = self._field(header, rank)
        proof = self.pages[header.page].prove(header.prefix, field.ordinal)
        return Opening(header, rank, field, proof)

    def query(self, root_hid, key):
        h, path = self.headers[root_hid], []
        while True:
            low, high = 0, h.count
            while low < high:
                mid = (low+high)//2
                item = self._field(h, mid).payload
                boundary = item.key if h.level == 0 else item.lo
                self.events['query_search_reads'] += 1
                if boundary <= key:
                    low = mid+1
                else:
                    high = mid
            rank = low-1
            assert rank >= 0  # Sentinel / permanent lower fence.
            opening = self._open(h, rank)
            item = opening.entry.payload
            if h.level == 0:
                leaves = [opening]
                if item.key != key and rank+1 < h.count:
                    leaves.append(self._open(h, rank+1))
                return QueryProof(tuple(path), tuple(leaves))
            assert item.lo <= key < item.hi
            path.append(opening)
            h = self.headers[item.child_header]

    def audit(self, expected):
        seen, got = set(), {}

        def visit(node):
            assert node.nid not in seen
            seen.add(node.nid)
            node.order.audit()
            h = self.headers[node.hid]
            assert (h.lo, h.hi, h.count, h.level) == (node.lo, node.hi, node.order.count, node.level)
            if node.parent is not None:
                assert node.b == self.degree and node.order.count >= self.degree//2
            elif node.level:
                assert node.order.count >= 2
            items = self._ordered(node)
            for rank, item in enumerate(items):
                assert self._field(h, rank).payload == item
            if node.level == 0:
                assert [x.key for x in items] == sorted(x.key for x in items)
                assert items[0].key == node.lo
                for rank, item in enumerate(items):
                    assert node.lo <= item.key < node.hi and item.key not in got
                    assert self.fingers[item.key] == (node.nid, node.order.slot(rank))
                    got[item.key] = item.value
            else:
                assert items[0].lo == node.lo and items[-1].hi == node.hi
                for rank, item in enumerate(items):
                    if rank:
                        assert items[rank-1].hi == item.lo
                    child = self.nodes[item.child_node]
                    assert item == self._branch(child)
                    assert child.level == node.level-1
                    assert (child.parent, child.parent_slot) == (node.nid, node.order.slot(rank))
                    visit(child)
        assert self.root.parent is None and (self.root.lo, self.root.hi) == (0, LIMIT)
        visit(self.root)
        assert len(seen) == len(self.nodes)
        assert got == expected and self.keys == sorted(expected)
        entries = sum(len(p.entries) for p in self.pages)
        assert entries == self.events['base_entries']+self.events['edit_entries']
        assert self.ledger.calls == 3*entries+len(self.headers)
        assert self.events['rollover_base_entries'] <= self.events['field_edits']
        assert sum(p.nodes for p in self.pages) == 2*entries
        self.events['current_audits'] += 1


def open_field(expected, proof):
    h, field = proof.header, proof.entry
    if h.b not in (2, 4, 8, 16) or not 1 <= h.count <= h.b:
        return None
    if not (h.b <= h.prefix <= 2*h.b and 0 <= proof.rank < h.count and 0 <= h.level <= 32):
        return None
    if not 0 <= h.lo < h.hi <= LIMIT or len(h.root) != 32:
        return None
    if digest(b'index-header', h.encode()) != expected:
        return None
    slot = h.slot(proof.rank)
    if not 0 <= slot < h.b:
        return None
    ordinal = h.selected(slot)
    if (field.node, field.page, field.ordinal, field.slot) != (h.node, h.page, ordinal, slot):
        return None
    if not verify_position(h.root, h.prefix, ordinal, field, proof.position):
        return None
    return field.payload


def verify(root_hash, key, proof, field_verifier=open_field):
    if not 0 <= key < LIMIT or len(proof.path) > 32 or not 1 <= len(proof.leaf) <= 2:
        return False, None
    expected, interval, level, child_context = root_hash, (0, LIMIT), None, None
    for opening in proof.path:
        h = opening.header
        if (h.lo, h.hi) != interval or (level is not None and h.level != level):
            return False, None
        if child_context is not None and (h.node, h.hid) != child_context:
            return False, None
        item = field_verifier(expected, opening)
        if h.level == 0 or not isinstance(item, Branch) or not item.lo <= key < item.hi:
            return False, None
        expected, interval, level = item.child_hash, (item.lo, item.hi), h.level-1
        child_context = item.child_node, item.child_header
    opening = proof.leaf[0]
    h = opening.header
    if h.level != 0 or (h.lo, h.hi) != interval or not h.lo <= key < h.hi:
        return False, None
    if level is not None and level != 0:
        return False, None
    if child_context is not None and (h.node, h.hid) != child_context:
        return False, None
    item = field_verifier(expected, opening)
    if not isinstance(item, Leaf) or item.key > key:
        return False, None
    if item.key == key:
        return (True, item.value) if len(proof.leaf) == 1 else (False, None)
    if opening.rank+1 == h.count:
        return (True, None) if len(proof.leaf) == 1 else (False, None)
    if len(proof.leaf) != 2 or proof.leaf[1].rank != opening.rank+1:
        return False, None
    successor = field_verifier(expected, proof.leaf[1])
    if not isinstance(successor, Leaf) or successor.key <= key:
        return False, None
    return True, None


def test_order():
    cases = 0
    rng = random.Random(15112026)
    for b in (2, 4, 8, 16):
        permutations = list(itertools.permutations(range(b))) if b <= 4 else [rng.sample(range(b), b) for _ in range(80)]
        for keys in permutations:
            order, inserted = Order(b), []
            for key in keys:
                rank = sum(old < key for old in inserted)
                slot = order.insert(rank)
                assert slot == len(inserted)
                inserted.append(key)
                assert [inserted[order.slot(r)] for r in range(order.count)] == sorted(inserted)
                order.audit()
                cases += 1
    return cases


def run(degree, pattern, seed, index_type=Index, verifier=verify):
    rng = random.Random(seed)
    count = 160
    keys = [3*i+2 for i in range(count)]
    if pattern == 'descending':
        keys.reverse()
    elif pattern == 'random':
        rng.shuffle(keys)
    index, expected, snapshots = index_type(degree), {0: 0}, []
    snapshots.append((index.root.hid, dict(expected)))
    for i, key in enumerate(keys):
        expected[key] = i+1
        index.set(key, i+1)
        index.audit(expected)
        snapshots.append((index.root.hid, dict(expected)))
    for i in range(96):
        key = keys[0] if i % 3 else rng.choice(keys)
        expected[key] = count+i+1
        index.set(key, count+i+1)
        index.audit(expected)
        snapshots.append((index.root.hid, dict(expected)))
    queries = rejected = 0
    for hid, oracle in snapshots:
        checkpoint = index.headers[hid].hashed
        # Include misses at the beginning, interior gaps, and after all keys.
        requests = [0, 1, 2, 3, 4, 7, 15, 30, 100, 200, 300, 481, LIMIT-1]
        requests.extend(rng.sample(list(oracle), min(8, len(oracle))))
        for key in requests:
            proof = index.query(hid, key)
            assert verifier(checkpoint, key, proof) == (True, oracle.get(key))
            first = proof.leaf[0]
            attacks = [
                replace(proof, leaf=(replace(first, entry=replace(first.entry, payload=replace(first.entry.payload, value=999999))),)+proof.leaf[1:]),
                replace(proof, leaf=(replace(first, rank=(first.rank+1) % first.header.count),)+proof.leaf[1:])
            ]
            # A rank change is an actual mutation only when the leaf has >1 key.
            for attack in attacks[:1 if first.header.count == 1 else 2]:
                assert not verifier(checkpoint, key, attack)[0]
                rejected += 1
            if hid != index.root.hid:
                assert not verifier(index.headers[index.root.hid].hashed, key, proof)[0]
                rejected += 1
            queries += 1
    # Genuine but nonadjacent neighbors must not prove an existing middle key absent.
    adjacency = 0
    for node in index.nodes:
        if node.level == 0 and node.order.count >= 3:
            h = index.headers[node.hid]
            key = index._field(h, 1).payload.key
            proof = index.query(index.root.hid, key)
            forged = replace(proof, leaf=(index._open(h, 0), index._open(h, 2)))
            assert not verifier(index.headers[index.root.hid].hashed, key, forged)[0]
            adjacency += 1
    assert adjacency > 0 and index.events['splits'] > 0 and index.events['root_grows'] >= 1
    return {'degree': degree, 'pattern': pattern, 'keys_with_sentinel': len(expected),
            'root_level': index.root.level, 'nodes': len(index.nodes), 'pages': len(index.pages),
            'entries': sum(len(p.entries) for p in index.pages), 'headers': len(index.headers),
            'hash_calls': index.ledger.calls, 'hash_input_bytes': index.ledger.input_bytes,
            'historical_queries': queries, 'tampered_or_wrong_root_rejections': rejected,
            'nonadjacent_genuine_neighbor_rejections': adjacency, 'events': dict(index.events)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('Run without -O; assertions implement this diagnostic.')
    order_cases = test_order()
    scenarios = [run(b, pattern, 15112026) for b in (4, 8, 16)
                 for pattern in ('ascending', 'descending', 'random')]
    sources = [Path(__file__), Path(__file__).with_name('check_skew_page_authentication.py')]
    result = {'scope': 'balanced historical index correctness and counted authentication; locator is a sorted-list oracle; no timings',
              'source_sha256': {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
              'packed_order_cases': order_cases, 'scenarios': scenarios}
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps({'passed': True, 'packed_order_cases': order_cases, 'scenarios': len(scenarios),
                      'historical_queries': sum(x['historical_queries'] for x in scenarios),
                      'rejected': sum(x['tampered_or_wrong_root_rejections']+
                                      x['nonadjacent_genuine_neighbor_rejections'] for x in scenarios)}))


if __name__ == '__main__':
    main()
