#!/usr/bin/env python3
"""Insertion-only x-fast fence directory, AVL buckets, and historical gap handles.

Established bucketing and trie techniques, not a new predecessor primitive.
This diagnostic counts actual structural operations; it does not time them or
prove that SHAKE implements the private random hashing premise of an expected
bound. Deliberately colliding table hashes must preserve exact key semantics.
"""

import argparse
from bisect import bisect_left
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import random

from check_known_gap_history import KnownGapMap


@dataclass(eq=False)
class Item:
    key: int
    value: object
    prev: object = None
    next: object = None


@dataclass(eq=False)
class Node:
    item: Item
    left: object = None
    right: object = None
    height: int = 1
    size: int = 1
    first: object = None
    last: object = None

    def __post_init__(self):
        self.first = self.last = self.item


def height(node):
    return 0 if node is None else node.height


def refresh(node):
    node.height = 1+max(height(node.left), height(node.right))
    node.size = 1+(0 if node.left is None else node.left.size)
    node.size += 0 if node.right is None else node.right.size
    node.first = node.item if node.left is None else node.left.first
    node.last = node.item if node.right is None else node.right.last
    return node


@dataclass(eq=False)
class Bucket:
    lower: object = None
    root: object = None
    prev: object = None
    next: object = None


@dataclass
class PrefixInfo:
    first: Bucket
    last: Bucket


@dataclass
class Entry:
    key: tuple
    hash: int
    value: PrefixInfo
    next: object = None


class PrefixTable:
    """Explicit chaining, exact key comparison, cached hashes, and doubling."""

    def __init__(self, key_bits, seed, word_bits=64, collide=False):
        self.key_bytes, self.seed = (key_bits+7)//8, bytes(seed)
        self.word_bits, self.limit = word_bits, 1 << word_bits
        self.collide = collide
        self.heads, self.count = [None, None], 0
        self.hash_calls = self.hash_bytes = self.chain_steps = 0
        self.key_comparisons = self.moved = 0
        self.initialized = 2

    def hash_key(self, key):
        length, prefix = key
        framed = (b'private-prefix/v1\0'+len(self.seed).to_bytes(8, 'big')+
                  self.seed+length.to_bytes(8, 'big')+
                  prefix.to_bytes(self.key_bytes, 'big'))
        self.hash_calls += 1
        self.hash_bytes += len(framed)
        if self.collide:
            return 0
        return int.from_bytes(hashlib.shake_256(framed).digest(
            (self.word_bits+7)//8), 'big') & (self.limit-1)

    def search(self, key, digest):
        node = self.heads[digest & (len(self.heads)-1)]
        while node is not None:
            self.chain_steps += 1
            if digest == node.hash:
                self.key_comparisons += 1
                if node.key == key:
                    return node
            node = node.next
        return None

    def reserve(self, count):
        capacity = len(self.heads)
        while capacity < self.count+count:
            capacity *= 2
        if self.count+count >= self.limit or capacity >= self.limit:
            raise ValueError('finite prefix table capacity exhausted')

    def get(self, key):
        node = self.search(key, self.hash_key(key))
        return None if node is None else node.value

    def get_or_add(self, key, value):
        digest = self.hash_key(key)
        old = self.search(key, digest)
        if old is not None:
            return old.value
        self.reserve(1)
        if self.count == len(self.heads):
            heads = [None]*(2*len(self.heads))
            self.initialized += len(heads)
            for node in self.heads:
                while node is not None:
                    following = node.next
                    index = node.hash & (len(heads)-1)
                    node.next, heads[index] = heads[index], node
                    self.moved += 1
                    node = following
            self.heads = heads
        index = digest & (len(self.heads)-1)
        self.heads[index] = Entry(key, digest, value, self.heads[index])
        self.count += 1
        return value

    def entries(self):
        for node in self.heads:
            while node is not None:
                yield node
                node = node.next


@dataclass(frozen=True)
class Located:
    owner: object
    epoch: int
    key: int
    bucket: Bucket
    found: object
    pred: object
    succ: object


class PrefixLocator:
    def __init__(self, key_bits=256, seed=b'diagnostic', word_bits=64,
                 collide=False):
        if not (type(key_bits) is int and 1 <= key_bits < 1 << 64):
            raise ValueError('invalid key width')
        if not (type(word_bits) is int and 8 <= word_bits <= 64):
            raise ValueError('invalid diagnostic address width')
        self.key_bits, self.limit = key_bits, 1 << word_bits
        self.key_limit = 1 << key_bits
        self.K = 1 << (max(2, key_bits)-1).bit_length()
        if 2*self.K+1 >= self.limit:
            raise ValueError('bucket capacity does not fit address profile')
        self.table = PrefixTable(key_bits, seed, word_bits, collide)
        self.first = Bucket()
        self.count = self.epoch = self.splits = self.fence_visits = 0
        self.search_steps = self.insert_steps = self.rotations = 0
        self.rebuild_nodes = self.split_walks = self.max_prefix_probes = 0

    def rotate(self, node, left):
        side, other = ('right', 'left') if left else ('left', 'right')
        top = getattr(node, side)
        setattr(node, side, getattr(top, other))
        setattr(top, other, node)
        refresh(node)
        self.rotations += 1
        return refresh(top)

    def insert_node(self, node, item):
        if node is None:
            return Node(item)
        self.insert_steps += 1
        side = 'left' if item.key < node.item.key else 'right'
        setattr(node, side, self.insert_node(getattr(node, side), item))
        refresh(node)
        difference = height(node.left)-height(node.right)
        if difference > 1:
            if height(node.left.left) < height(node.left.right):
                node.left = self.rotate(node.left, True)
            return self.rotate(node, False)
        if difference < -1:
            if height(node.right.right) < height(node.right.left):
                node.right = self.rotate(node.right, False)
            return self.rotate(node, True)
        return node

    def split(self, bucket):
        items = []

        def visit(node):
            if node is not None:
                visit(node.left)
                items.append(node.item)
                self.split_walks += 1
                visit(node.right)

        def build(lo, hi):
            if lo == hi:
                return None
            mid = (lo+hi)//2
            node = Node(items[mid], build(lo, mid), build(mid+1, hi))
            self.rebuild_nodes += 1
            return refresh(node)

        visit(bucket.root)
        assert len(items) == 2*self.K+1
        bucket.root = build(0, self.K)
        right = Bucket(items[self.K].key, build(self.K, len(items)),
                       bucket, bucket.next)
        if bucket.next is not None:
            bucket.next.prev = right
        bucket.next = right
        for length in range(self.key_bits+1):
            prefix = right.lower >> (self.key_bits-length)
            info = self.table.get_or_add((length, prefix), PrefixInfo(right, right))
            if right.lower < info.first.lower:
                info.first = right
            if right.lower > info.last.lower:
                info.last = right
            self.fence_visits += 1
        self.splits += 1

    def locate(self, key):
        if type(key) is not int or not 0 <= key < self.key_limit:
            raise ValueError('invalid canonical key')
        before = self.table.hash_calls
        if self.splits == 0:
            bucket = self.first
        else:
            lo, hi = 0, self.key_bits+1
            while lo+1 < hi:
                mid = (lo+hi)//2
                info = self.table.get((mid, key >> (self.key_bits-mid)))
                if info is None:
                    hi = mid
                else:
                    lo = mid
            info = self.table.get((lo, key >> (self.key_bits-lo)))
            assert info is not None
            if lo == self.key_bits:
                bucket = info.first
            elif (key >> (self.key_bits-lo-1)) & 1:
                bucket = info.last
            else:
                bucket = info.first.prev
        probes = self.table.hash_calls-before
        self.max_prefix_probes = max(self.max_prefix_probes, probes)
        assert probes <= (self.key_bits+1).bit_length()+1
        node, found, pred, succ = bucket.root, None, None, None
        while node is not None:
            self.search_steps += 1
            if key == node.item.key:
                found, pred, succ = node.item, node.item.prev, node.item.next
                break
            if key < node.item.key:
                succ, node = node.item, node.left
            else:
                pred, node = node.item, node.right
        if found is None:
            if pred is None and bucket.prev is not None:
                pred = bucket.prev.root.last
            if succ is None and bucket.next is not None:
                succ = bucket.next.root.first
        return Located(self, self.epoch, key, bucket, found, pred, succ)

    def insert(self, key, value, location):
        if (location.owner is not self or location.epoch != self.epoch or
                location.key != key or location.found is not None):
            raise ValueError('stale or incompatible insertion handle')
        if self.count+1 >= self.limit:
            raise ValueError('finite locator capacity exhausted')
        bucket = location.bucket
        if bucket.root is not None and bucket.root.size == 2*self.K:
            self.table.reserve(self.key_bits+1)
        item = Item(key, value, location.pred, location.succ)
        if item.prev is not None:
            item.prev.next = item
        if item.next is not None:
            item.next.prev = item
        bucket.root = self.insert_node(bucket.root, item)
        self.count += 1
        self.epoch += 1
        if bucket.root.size > 2*self.K:
            self.split(bucket)
        assert self.fence_visits == (self.key_bits+1)*self.splits
        assert self.splits*self.K <= self.count
        assert self.fence_visits <= 2*self.count
        assert self.rebuild_nodes == self.split_walks <= 3*self.count
        assert self.table.moved < 2*max(1, self.table.count)
        assert self.table.initialized < 4*max(1, self.table.count)
        return item

    def check(self):
        """Exhaustive diagnostic audit, excluded from algorithmic work bounds."""
        items, fences, buckets = [], [], []

        def walk(node):
            if node is None:
                return []
            left, right = walk(node.left), walk(node.right)
            result = left+[node.item]+right
            assert abs(height(node.left)-height(node.right)) <= 1
            assert node.height == 1+max(height(node.left), height(node.right))
            assert node.size == len(result)
            assert node.first is result[0] and node.last is result[-1]
            assert all(a.key < b.key for a, b in zip(result, result[1:]))
            return result

        bucket, previous = self.first, None
        while bucket is not None:
            assert bucket.prev is previous
            local = walk(bucket.root)
            assert len(local) <= 2*self.K
            if self.splits:
                assert len(local) >= self.K
            if previous is None:
                assert bucket.lower is None
            else:
                assert local[0].key == bucket.lower
                assert previous.root.last.key < bucket.lower
                fences.append(bucket)
            items.extend(local)
            buckets.append(bucket)
            previous, bucket = bucket, bucket.next
        assert len(items) == self.count and len(fences) == self.splits
        for i, item in enumerate(items):
            assert item.prev is (None if i == 0 else items[i-1])
            assert item.next is (None if i+1 == len(items) else items[i+1])
        expected = {}
        for fence in fences:
            for length in range(self.key_bits+1):
                key = length, fence.lower >> (self.key_bits-length)
                if key not in expected:
                    expected[key] = [fence, fence]
                else:
                    expected[key][1] = fence
        actual = {entry.key: entry for entry in self.table.entries()}
        assert actual.keys() == expected.keys()
        assert len(actual) == self.table.count
        for key, (first, last) in expected.items():
            assert actual[key].value.first is first and actual[key].value.last is last
        return len(buckets)

    def accounting(self):
        return dict(keys=self.count, buckets=self.splits+1, K=self.K,
                    fence_visits=self.fence_visits, prefixes=self.table.count,
                    prefix_hashes=self.table.hash_calls, hash_bytes=self.table.hash_bytes,
                    chain_steps=self.table.chain_steps, key_comparisons=self.table.key_comparisons,
                    table_cells=len(self.table.heads), initialized_cells=self.table.initialized,
                    relocated_entries=self.table.moved, search_steps=self.search_steps,
                    insert_steps=self.insert_steps, rotations=self.rotations,
                    rebuilt_nodes=self.rebuild_nodes, max_prefix_probes=self.max_prefix_probes)


def exercise(width, count, order, seed, collide=False):
    rng = random.Random(1000+width)
    if width <= 10:
        values = list(range(1 << width))
        rng.shuffle(values)
        values = values[:count]
    else:
        values = rng.sample(range(1 << min(width, 30)), count)
        # Distribute high bits, including multiword comparisons and common prefixes.
        if width > 30:
            values = [(x << (width-30)) | (i & 3)
                      for i, x in enumerate(values)]
    values.sort(reverse=order == 'descending')
    if order == 'shuffle':
        rng.shuffle(values)
    locator = PrefixLocator(width, seed, collide=collide)
    helper = KnownGapMap(width)
    oracle, slots, versions = [], {}, [(0, [], {})]
    transcript = hashlib.sha256()
    operations = 0
    for i, key in enumerate(values):
        for value in ([key, key] if i % 7 == 0 else [key]):
            index = bisect_left(oracle, value)
            exists = index < len(oracle) and oracle[index] == value
            expected_pred = None if index == 0 else oracle[index-1]
            following = index+int(exists)
            expected_succ = None if following == len(oracle) else oracle[following]
            where = locator.locate(value)
            assert (None if where.pred is None else where.pred.key) == expected_pred
            assert (None if where.succ is None else where.succ.key) == expected_succ
            assert (where.found is not None) == exists
            slot = slots[value] if exists else len(slots)+1
            live = helper.advance(value, slot,
                None if where.found is None else where.found.value,
                None if where.pred is None else where.pred.value,
                None if where.succ is None else where.succ.value)
            if not exists:
                locator.insert(value, live, where)
                oracle.insert(index, value)  # Explicit test oracle, not the locator.
                slots[value] = slot
            operations += 1
            transcript.update(json.dumps([helper.version, value, slot, expected_pred,
                                          expected_succ]).encode())
        if i < 4 or (i+1) % max(1, count//40) == 0 or i+1 == count:
            versions.append((helper.version, list(oracle), dict(slots)))
    # The widest fixture first splits on its final insertion: explicitly query
    # after that split, including every fence, neighboring gaps and endpoints.
    probes = [0, (1 << width)-1]+oracle[::max(1, len(oracle)//100)]
    bucket = locator.first.next
    while bucket is not None:
        probes.append(bucket.lower)
        bucket = bucket.next
    probes = sorted(set(probes+[max(0, x-1) for x in probes]+
                        [min((1 << width)-1, x+1) for x in probes]))
    for key in probes:
        at = bisect_left(oracle, key)
        exists = at < len(oracle) and oracle[at] == key
        following = at+int(exists)
        where = locator.locate(key)
        assert (None if where.found is None else where.found.value.slot) == slots.get(key)
        assert (None if where.pred is None else where.pred.key) == (None if at == 0 else oracle[at-1])
        assert (None if where.succ is None else where.succ.key) == (
            None if following == len(oracle) else oracle[following])
    if locator.splits:
        assert locator.max_prefix_probes > 0
    locator.check()
    helper.audit()
    accounting = locator.accounting()
    accounting.update(helper_pages=len(helper.pages), helper_writes=helper.pointer_writes,
                      helper_copies=helper.copies, helper_recolors=helper.recolors,
                      helper_repairs=helper.repairs, helper_gap_reads=helper.gap_reads,
                      max_helper_gap_reads=helper.max_gap_reads)
    history = helper.freeze()
    helper.root = None
    helper = locator = where = live = None
    queries = 0
    for version, known, mapping in versions:
        samples = [0, (1 << width)-1]+known[::max(1, len(known)//70)]
        samples += [max(0, key-1) for key in samples[2:]]
        for key in samples:
            at = bisect_left(known, key)
            expected = mapping[key] if key in mapping else None
            predecessor = None if at == 0 else mapping[known[at-1]]
            found, pred, visits = history.find(version, key)
            assert found == expected
            if expected is None:
                assert pred == predecessor
            assert visits <= 2*(len(known)+1).bit_length()
            queries += 1
            transcript.update(json.dumps([version, key, found,
                                          pred if found is None else None]).encode())
    return dict(width=width, count=count, order=order, seed=seed.hex(),
                forced_hash_collision=collide, operations=operations,
                postbuild_queries=len(probes),
                old_queries=queries, semantic_sha256=transcript.hexdigest(),
                accounting=accounting)


def guard_checks():
    locator = PrefixLocator(8, b'guards')
    absent = locator.locate(4)
    locator.insert(4, 'four', absent)
    rejected = 0
    for key, handle in [(4, absent), (4, locator.locate(4)),
                        (5, locator.locate(6)), (5, PrefixLocator(8).locate(5))]:
        try:
            locator.insert(key, None, handle)
        except ValueError:
            rejected += 1
        else:
            raise AssertionError('invalid handle accepted')
    for key in (-1, 256, True):
        try:
            locator.locate(key)
        except ValueError:
            rejected += 1
        else:
            raise AssertionError('invalid key accepted')
    # Reserving all potential new prefixes must fail before any insertion write.
    small = PrefixLocator(8, b'capacity', word_bits=8)
    for key in range(240):
        where = small.locate(key)
        try:
            small.insert(key, key, where)
        except ValueError:
            assert small.count == key
            small.check()
            rejected += 1
            break
    else:
        # Either the dictionary guard or the distinct-count guard must activate.
        for key in range(240, 256):
            try:
                small.insert(key, key, small.locate(key))
            except ValueError:
                assert small.count == key
                small.check()
                rejected += 1
                break
        else:
            raise AssertionError('finite count wrapped')
    assert rejected == 8
    return rejected


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    fixtures = []
    for width, count in ((1, 2), (8, 256), (9, 512), (16, 2048),
                         (64, 2048), (256, 2048), (1025, 4097)):
        for order in ('ascending', 'descending', 'shuffle'):
            fixtures.append(exercise(width, count, order, b'private-seed-A'))
    for width, count in ((8, 256), (16, 2048), (256, 2048)):
        baseline = next(f for f in fixtures if f['width'] == width and f['order'] == 'shuffle')
        for seed, collide in ((b'private-seed-B', False), (b'bad-hash', True)):
            result = exercise(width, count, 'shuffle', seed, collide)
            assert result['semantic_sha256'] == baseline['semantic_sha256']
            fixtures.append(result)
    output = dict(status='ok', theorem_premise='expected private hashing; sequence independent of its choices',
                  claims_timing=False, claims_concrete_hash_security=False,
                  source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  helper_sha256=hashlib.sha256(Path(__file__).with_name(
                      'check_known_gap_history.py').read_bytes()).hexdigest(),
                  fixtures=fixtures, finite_and_handle_rejections=guard_checks(),
                  total_operations=sum(f['operations'] for f in fixtures),
                  total_postbuild_queries=sum(f['postbuild_queries'] for f in fixtures),
                  total_old_queries=sum(f['old_queries'] for f in fixtures),
                  seed_independent_comparisons=6)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(output, indent=2)+'\n')
    print(json.dumps({k: v for k, v in output.items() if k != 'fixtures'}, sort_keys=True))


if __name__ == '__main__':
    main()
