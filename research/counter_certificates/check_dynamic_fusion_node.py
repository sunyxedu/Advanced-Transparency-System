#!/usr/bin/env python3
"""Incremental packed fusion controls and historical authenticated queries.

PT (2014) is the underlying algorithm. Dynamic insertion/deletion/query never scan
the keys or rebuild a trie; recursive construction is only a test oracle.
Word arithmetic uses the fixed-width compression emulator, not native timing.
Myers pages authenticate old controls/fields in a separate finite fixture.
No full balanced log, reclamation, cryptographic parameters or novelty claim.
"""

import argparse
import bisect
from dataclasses import dataclass, replace
import hashlib
import itertools
import json
from pathlib import Path
import random
import struct

from check_dynamic_bit_compression import (
    Compression, Profile, insert_lane, remove_lane, low_mask, lsb,
)
from check_myers_page_authentication import (
    Archive, Context, Ledger, Metadata, Version, decode, hash_cell,
    selected, verify_field,
)


class Invalid(Exception):
    pass


@dataclass(frozen=True)
class NodeProfile:
    word: Profile
    row_bits: int
    slot_bits: int
    starts: int
    guards: int
    data: int
    matrix_mask: int

    @classmethod
    def make(cls, w, k):
        p = Profile.make(w, k)
        row_bits = 2*k
        starts = sum(1 << (row_bits*i) for i in range(k))
        return cls(p, row_bits, (k-1).bit_length(), starts, starts << k,
                   starts*low_mask(k), low_mask(k*row_bits))


class Controls:
    def __init__(self, profile):
        self.p = profile
        self.compression = Compression(profile.word)
        self.count = self.index = self.used = self.branch = self.free = 0

    def words(self):
        c = self.compression
        return (self.count, self.index, self.used, self.branch, self.free,
                c.count, c.bits, c.shifts, c.reorder, c.positions)

    @classmethod
    def from_words(cls, p, words):
        if len(words) != 10 or any(not 0 <= x <= p.word.mask for x in words):
            raise Invalid('control words')
        obj = cls(p)
        c = obj.compression
        (obj.count, obj.index, obj.used, obj.branch, obj.free,
         c.count, c.bits, c.shifts, c.reorder, c.positions) = words
        if obj.count > p.word.k or c.count > p.word.k:
            raise Invalid('counts')
        return obj

    def match(self, key):
        p = self.p
        sketch = self.compression.compress(key)
        differences = ((sketch*p.starts) ^ self.branch) & ~self.free & p.data
        nonzero = ((differences | p.guards)-p.starts) & p.guards
        matches = (p.guards ^ nonzero) & low_mask(self.count*p.row_bits)
        if not matches:
            raise Invalid('no match')
        return lsb(matches) >> (p.row_bits.bit_length()-1)

    def slot(self, row):
        if not 0 <= row < self.count:
            raise Invalid('row')
        return (self.index >> (row*self.p.slot_bits)) & (self.p.word.k-1)


class Node(Controls):
    def __init__(self, profile):
        super().__init__(profile)
        self.keys = [None]*profile.word.k

    def insert(self, key, slot=None):
        p, c = self.p, self.compression
        assert 0 <= key <= p.word.mask
        if self.count:
            match = self.match(key)
            y = self.keys[self.slot(match)]  # Only one full-key read.
            if key == y:
                return False
            j = (key ^ y).bit_length()-1
            low = low_mask(j)
            first, last = self.match(key & ~low), self.match(key | low)
            rank = first if key < y else last+1
        else:
            rank = 0
        assert self.count < p.word.k
        available = low_mask(p.word.k) ^ self.used
        slot = lsb(available) if slot is None else slot
        assert 0 <= slot < p.word.k and available & (1 << slot)
        if self.count:
            h = c.rank_lt(j)
            column = p.starts << h
            if not c.bits & (1 << j):
                c.add(j)
                before = p.starts*low_mask(h)
                self.branch = ((self.branch & before)
                               | ((self.branch & ~before) << 1)) & p.matrix_mask
                self.free = (((self.free & before)
                             | ((self.free & ~before) << 1)) | column) & p.matrix_mask
            rows = low_mask((last+1)*p.row_bits) ^ low_mask(first*p.row_bits)
            affected = rows & column
            self.free &= ~affected
            self.branch = (self.branch & ~affected) | (affected if (y >> j) & 1 else 0)
            old_branch = (self.branch >> (match*p.row_bits)) & low_mask(p.word.k)
            old_free = (self.free >> (match*p.row_bits)) & low_mask(p.word.k)
            new_branch = (old_branch & ~low_mask(h+1)) | (((key >> j) & 1) << h)
            new_free = (old_free & ~low_mask(h+1)) | low_mask(h)
            self.branch = insert_lane(self.branch, p.row_bits, rank,
                                      new_branch, p.matrix_mask)
            self.free = insert_lane(self.free, p.row_bits, rank, new_free, p.matrix_mask)
        self.index = insert_lane(self.index, p.slot_bits, rank, slot, p.word.mask)
        self.used |= 1 << slot
        self.keys[slot] = key
        self.count += 1
        return True

    def delete(self, key):
        """Invert a compressed-trie leaf insertion with one full-key read."""
        p, c = self.p, self.compression
        assert 0 <= key <= p.word.mask
        if not self.count:
            return False
        row = self.match(key)
        slot = self.slot(row)
        if self.keys[slot] != key:
            return False
        if self.count == 1:
            self.compression = Compression(p.word)
            self.count = self.index = self.used = self.branch = self.free = 0
            self.keys[slot] = None
            return True

        # The lowest cared-for bit is this leaf's parent branch. It may
        # also branch in a disjoint subtree, so do not drop it globally yet.
        care = ~(self.free >> (row*p.row_bits)) & low_mask(c.count)
        h = lsb(care)
        j = (c.positions >> (h*p.word.c_bits)) & low_mask(p.word.c_bits)
        low = low_mask(j+1)
        first, last = self.match(key & ~low), self.match(key | low)
        rows = low_mask((last+1)*p.row_bits) ^ low_mask(first*p.row_bits)
        column = p.starts << h
        self.free |= rows & column
        self.branch &= ~(rows & column)
        self.branch = remove_lane(self.branch, p.row_bits, row)
        self.free = remove_lane(self.free, p.row_bits, row)
        self.index = remove_lane(self.index, p.slot_bits, row)
        self.count -= 1
        active = low_mask(self.count*p.row_bits)
        self.branch &= active
        self.free &= active
        if not (~self.free & column & active):
            before = p.starts*low_mask(h)
            after = p.data ^ (p.starts*low_mask(h+1))
            self.branch = (self.branch & before) | ((self.branch & after) >> 1)
            self.free = (self.free & before) | ((self.free & after) >> 1)
            c.remove(j)
        self.used &= ~(1 << slot)
        self.keys[slot] = None
        return True


def predecessor(control, key, fetch):
    if not 0 <= key <= control.p.word.mask:
        raise Invalid('key')
    if not control.count:
        return None
    cache = {}

    def get(row):
        slot = control.slot(row)
        if slot not in cache:
            if len(cache) == 2:
                raise Invalid('read bound')
            entry = fetch(slot)
            if not 0 <= entry[0] <= control.p.word.mask:
                raise Invalid('field key')
            cache[slot] = entry
        return cache[slot]

    row = control.match(key)
    y, _ = get(row)
    if y != key:
        low = low_mask((key ^ y).bit_length()-1)
        row = control.match(key & ~low)-1 if key < y else control.match(key | low)
    return None if row == -1 else get(row)


def oracle_controls(keys, p):
    order = sorted((i for i, key in enumerate(keys) if key is not None), key=keys.__getitem__)
    care = {i: set() for i in order}

    def visit(slots):
        if len(slots) < 2:
            return
        bit = (keys[slots[0]] ^ keys[slots[-1]]).bit_length()-1
        for slot in slots:
            care[slot].add(bit)
        visit([i for i in slots if not (keys[i] >> bit) & 1])
        visit([i for i in slots if (keys[i] >> bit) & 1])

    visit(order)
    positions = sorted(set().union(*care.values())) if order else []
    branch = free = 0
    for row, slot in enumerate(order):
        for col, bit in enumerate(positions):
            if bit in care[slot]:
                branch |= ((keys[slot] >> bit) & 1) << (row*p.row_bits+col)
            else:
                free |= 1 << (row*p.row_bits+col)
    return order, positions, branch, free


def check_node(node, queries, counts):
    p, c = node.p, node.compression
    order, positions, branch, free = oracle_controls(node.keys, p)
    active = low_mask(node.count*p.row_bits)
    assert node.branch & active == branch and node.free & active == free
    assert c.bits == sum(1 << bit for bit in positions)
    assert c.count == len(positions)
    assert [node.slot(i) for i in range(node.count)] == order
    assert node.used == sum(1 << i for i in order)
    ordered = sorted(x for x in node.keys if x is not None)
    for query in queries:
        reads = []

        def fetch(slot):
            reads.append(slot)
            return node.keys[slot], slot

        answer = predecessor(node, query, fetch)
        rank = bisect.bisect_right(ordered, query)-1
        expected = ordered[rank] if rank >= 0 else None
        assert (None if answer is None else answer[0]) == expected
        assert len(reads) <= 2
        counts['queries'] += 1
        counts['field_reads'] += len(reads)
        counts['max_field_reads'] = max(counts['max_field_reads'], len(reads))
    counts['states'] += 1


CONTROL_DOMAIN = b'ats-research-packed-fusion-control-v1\x00'
AUTH_PROFILE = NodeProfile.make(256, 4)
CONTROL_BYTES = 8+10*(AUTH_PROFILE.word.w//8)


def encode_control(control):
    p = control.p.word
    return struct.pack('>II', p.w, p.k)+b''.join(x.to_bytes(p.w//8, 'big') for x in control.words())


def decode_control(body):
    p = AUTH_PROFILE
    if len(body) != CONTROL_BYTES or body[:8] != struct.pack('>II', 256, 4):
        raise Invalid('control format')
    return Controls.from_words(p, tuple(int.from_bytes(body[i:i+32], 'big')
                                       for i in range(8, len(body), 32)))


def hash_control(body):
    return hashlib.sha256(CONTROL_DOMAIN+body).digest()


@dataclass(frozen=True)
class QueryProof:
    header: bytes
    controls: bytes
    fields: tuple
    answer: object


def verify(version, key, proof):
    # Bound attacker-controlled hash input before hashing it. A rejected
    # oversized control body must not turn the fixed-work verifier into a scan.
    if not isinstance(proof.controls, bytes) or len(proof.controls) != CONTROL_BYTES:
        return False
    head = decode(proof.header)
    if (version.context.capacity != 4 or not 4 <= version.prefix <= 8 or head is None
            or head.context != version.context or head.length != version.prefix
            or head.metadata.complete != 1 or head.metadata.version != version.number
            or hash_cell(proof.header) != version.hashed
            or hash_control(proof.controls) != head.metadata.extra or len(proof.fields) > 2):
        return False
    try:
        control = decode_control(proof.controls)
        consumed = 0

        def fetch(slot):
            nonlocal consumed
            if consumed >= len(proof.fields):
                raise Invalid('missing field')
            path = proof.fields[consumed]
            consumed += 1
            if not path or path[0] != proof.header:
                raise Invalid('header mismatch')
            end = decode(path[-1])
            if end is None or not verify_field(version, slot, end.value, path):
                raise Invalid('field proof')
            return end.value >> 32, end.value & low_mask(32)

        pred = predecessor(control, key, fetch)
        answer = pred[1] if pred is not None and pred[0] == key else None
        return answer == proof.answer and consumed == len(proof.fields)
    except Invalid:
        return False


class AuthenticatedPage:
    """Finite old-root adapter. Rebase scans are explicit O(k), not hidden."""

    def __init__(self):
        self.node = Node(AUTH_PROFILE)
        self.values = [0]*4
        self.archives = []
        self.snapshots = []
        self.number = 0
        self.ledger = Ledger()
        self.control_hashes = 0
        self.selectors = 0
        self.rebase()

    def metadata(self):
        self.control_hashes += 1
        self.number += 1
        return Metadata(1, self.number, self.selectors, hash_control(encode_control(self.node)))

    def save(self):
        a = self.archives[-1]
        v = Version(a.context, len(a.cells)-1, self.number, a.hashes[-1])
        expected = {k: self.values[i] for i, k in enumerate(self.node.keys) if k is not None}
        self.snapshots.append((a, v, encode_control(self.node), expected))

    def rebase(self):
        a = Archive(Context(43, len(self.archives)+1, 4), self.ledger)
        self.archives.append(a)
        self.selectors = sum(slot << (3*slot) for slot in range(4))
        for slot in range(4):
            key = self.node.keys[slot] or 0
            meta = self.metadata() if slot == 3 else Metadata()
            a.append(slot, (key << 32) | self.values[slot], meta)
        self.save()

    def write(self, slot, value, new_key=None):
        if len(self.archives[-1].cells)-1 == 8:
            self.rebase()
        if new_key is not None:
            assert self.node.insert(new_key, slot)
        self.values[slot] = value
        a = self.archives[-1]
        ordinal = len(a.cells)-1
        self.selectors = (self.selectors & ~(7 << (3*slot))) | (ordinal << (3*slot))
        a.append(slot, (self.node.keys[slot] << 32) | value, self.metadata())
        self.save()

    @staticmethod
    def prove(snapshot, key):
        a, v, body, _ = snapshot
        head = a.cells[v.prefix]
        control = decode_control(body)
        fields = []

        def fetch(slot):
            ordinal = selected(head.metadata.selectors, 4, slot)
            path = a.prove(v.prefix, ordinal)
            fields.append(path)
            end = decode(path[-1])
            return end.value >> 32, end.value & low_mask(32)

        pred = predecessor(control, key, fetch)
        answer = pred[1] if pred is not None and pred[0] == key else None
        return QueryProof(head.encode(), body, tuple(fields), answer)


def authenticated_checks():
    counts = dict(pages=0, snapshots=0, queries=0, rejections=0, max_field_reads=0,
                  control_body_bytes=CONTROL_BYTES, cell_hashes=0, control_hashes=0)
    rng = random.Random(101)
    for key_order in itertools.permutations([0, 3, 8, 15]):
        page = AuthenticatedPage()
        slots = rng.sample(range(4), 4)
        for key, slot in zip(key_order, slots):
            page.write(slot, 100+key, key)
        for step in range(6):
            page.write(step % 4, 200+step)
        for snapshot in page.snapshots:
            _, v, _, expected = snapshot
            for key in range(18):
                proof = page.prove(snapshot, key)
                assert proof.answer == expected.get(key) and verify(v, key, proof)
                counts['queries'] += 1
                counts['max_field_reads'] = max(counts['max_field_reads'], len(proof.fields))
                bad_answer = 999 if proof.answer is None else proof.answer+1
                altered_body = proof.controls[:-1]+bytes([proof.controls[-1] ^ 1])
                mutations = [replace(proof, answer=bad_answer), replace(proof, controls=altered_body),
                             replace(proof, controls=proof.controls[:-1]),
                             replace(proof, controls=proof.controls+bytes(1024))]
                if proof.fields:
                    mutations += [replace(proof, fields=proof.fields[:-1]),
                                  replace(proof, fields=proof.fields+(proof.fields[-1],))]
                for bad in mutations:
                    assert not verify(v, key, bad)
                    counts['rejections'] += 1
        counts['pages'] += len(page.archives)
        counts['snapshots'] += len(page.snapshots)
        counts['cell_hashes'] += page.ledger.calls
        counts['control_hashes'] += page.control_hashes
    return counts


def run():
    rng = random.Random(0xF0510)
    counts = dict(states=0, insertions=0, duplicate_checks=0, queries=0,
                  field_reads=0, max_field_reads=0)
    for w, k in [(256, 4), (4096, 8), (65536, 16)]:
        p = NodeProfile.make(w, k)
        batches = [list(range(k)), [1 << i for i in range(k)],
                   [p.word.mask-i for i in range(k)]]
        batches += [rng.sample(range(64), k) for _ in range(12)]
        batches += [list({rng.getrandbits(w) for _ in range(k)}) for _ in range(12)]
        for keys in batches:
            node = Node(p)
            for key, slot in zip(keys, rng.sample(range(k), k)):
                assert node.insert(key, slot)
                counts['insertions'] += 1
                queries = keys+[0, p.word.mask]+[rng.getrandbits(w) for _ in range(12)]
                check_node(node, queries, counts)
                before = node.words(), tuple(node.keys)
                assert not node.insert(key)
                assert before == (node.words(), tuple(node.keys))
                counts['duplicate_checks'] += 1
    p = NodeProfile.make(256, 4)
    for order in itertools.permutations([0, 1, 2, 3, 7, 8, 14, 15], 4):
        node = Node(p)
        for key, slot in zip(order, rng.sample(range(4), 4)):
            assert node.insert(key, slot)
            counts['insertions'] += 1
            check_node(node, range(18), counts)
    sources = [Path(__file__), Path(__file__).with_name('check_dynamic_bit_compression.py'),
               Path(__file__).with_name('check_myers_page_authentication.py')]
    return {'scope': 'incremental packed word algorithm and historical hash proofs; no timings',
            'source_sha256': {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
            'incremental': counts, 'authenticated': authenticated_checks(),
            'limits': ['this suite exercises insertion/query; mixed deletion has a separate diagnostic',
                       'test oracles alone rebuild tries or sort full keys',
                       'no balanced global index, physical reclamation or raw semantic certificates']}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    result = run()
    if args.output:
        args.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
