#!/usr/bin/env python3
"""Exact hashed skew-list/selector-page diagnostic; no performance experiment.

Skew lists are Okasaki's prior algorithm (1996 thesis, section 6.4.1).
This bounded SHA-256 fixture checks the local page interface only. It is not
a complete transparency log, a concrete PQ security claim, or an implementation
of B+ balancing, the current locator, ownership reclamation or certificates.
"""

import argparse
from dataclasses import dataclass, replace
import hashlib
import json
from pathlib import Path
import random
import struct


DOMAIN = b'ats-research-skew-page-v1\x00'
WORD_BYTES = 32


def digest(tag, data):
    return hashlib.sha256(DOMAIN+tag+b'\x00'+data).digest()


NIL = digest(b'nil', b'')


def uints(*values):
    return struct.pack('>'+'Q'*len(values), *values)


class HashLedger:
    def __init__(self):
        self.calls = self.input_bytes = 0

    def hash(self, tag, data):
        self.calls += 1
        self.input_bytes += len(DOMAIN)+len(tag)+1+len(data)
        return digest(tag, data)


@dataclass(frozen=True)
class Entry:
    node: int
    page: int
    ordinal: int
    slot: int
    value: int

    def encode(self):
        return uints(self.node, self.page, self.ordinal, self.slot, self.value)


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
class PositionProof:
    lists: tuple
    trees: tuple


class SkewArchive:
    def __init__(self, ledger):
        self.ledger = ledger
        self.heads, self.entries = [None], []
        self.nodes = 0

    def append(self, entry):
        assert entry.ordinal == len(self.entries)
        before = self.ledger.calls
        old = self.heads[-1]
        value_hash = self.ledger.hash(b'entry', entry.encode())
        if old is not None and old.tail is not None and old.tree.size == old.tail.tree.size:
            left, right, tail = old.tree, old.tail.tree, old.tail.tail
            body = value_hash+left.hashed+right.hashed
            tree = Tree(1+left.size+right.size, self.ledger.hash(b'node', body), body, left, right)
        else:
            tree = Tree(1, self.ledger.hash(b'leaf', value_hash), value_hash)
            tail = old
        body = uints(tree.size)+tree.hashed+(tail.hashed if tail else NIL)
        cell = Cell(self.ledger.hash(b'list', body), body, tree, tail)
        self.nodes += 2
        self.entries.append(entry)
        self.heads.append(cell)
        assert self.ledger.calls-before == 3
        assert self.nodes == 2*len(self.entries)
        return cell.hashed

    def prove(self, prefix, ordinal):
        assert 0 <= ordinal < prefix < len(self.heads)
        rank = prefix-1-ordinal
        cell = self.heads[prefix]
        lists, trees = [], []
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
                break
            child_size = (tree.size-1)//2
            if rank <= child_size:
                rank -= 1
                tree = tree.left
            else:
                rank -= child_size+1
                tree = tree.right
        assert len(lists)+len(trees) <= 2*(prefix+1).bit_length()+2
        return PositionProof(tuple(lists), tuple(trees))


def verify_position(root, prefix, ordinal, entry, proof):
    if not (0 <= ordinal < prefix < 1 << 64):
        return False
    bound = 2*(prefix+1).bit_length()+2
    if not proof.lists or not proof.trees or len(proof.lists)+len(proof.trees) > bound:
        return False
    rank, remaining, expected = prefix-1-ordinal, prefix, root
    size = None
    for i, body in enumerate(proof.lists):
        if len(body) != 72 or digest(b'list', body) != expected:
            return False
        size = struct.unpack('>Q', body[:8])[0]
        if not (0 < size <= remaining) or (size+1) & size:
            return False
        if rank < size:
            if i != len(proof.lists)-1:
                return False
            expected = body[8:40]
            break
        rank -= size
        remaining -= size
        expected = body[40:72]
    else:
        return False
    for i, body in enumerate(proof.trees):
        if len(body) != (32 if size == 1 else 96):
            return False
        if digest(b'leaf' if size == 1 else b'node', body) != expected:
            return False
        if rank == 0:
            return i == len(proof.trees)-1 and body[:32] == digest(b'entry', entry.encode())
        if size == 1:
            return False
        size = (size-1)//2
        if rank <= size:
            rank -= 1
            expected = body[32:64]
        else:
            rank -= size+1
            expected = body[64:96]
    return False


@dataclass(frozen=True)
class Header:
    node: int
    page: int
    capacity: int
    prefix: int
    root: bytes
    selectors: int

    def encode(self):
        return uints(self.node, self.page, self.capacity, self.prefix)+self.root+self.selectors.to_bytes(WORD_BYTES, 'big')

    def selected(self, slot):
        bits = (2*self.capacity-1).bit_length()
        return (self.selectors >> (slot*bits)) & (2*self.capacity-1)


@dataclass(frozen=True)
class FieldProof:
    header: Header
    entry: Entry
    position: PositionProof


class Pages:
    def __init__(self, b):
        assert b in (1, 2, 4, 8, 16)
        self.b, self.bits = b, (2*b-1).bit_length()
        assert b*self.bits <= WORD_BYTES*8
        self.ledger, self.pages, self.headers = HashLedger(), [], []
        self.current = None
        self._base([0]*b)

    def _header(self, root, selectors):
        h = Header(17, len(self.pages)-1, self.b, len(self.pages[-1].entries), root, selectors)
        commitment = self.ledger.hash(b'header', h.encode())
        self.headers.append((h, commitment))
        self.current = h
        return h, commitment

    def _base(self, values):
        page = SkewArchive(self.ledger)
        self.pages.append(page)
        for slot, value in enumerate(values):
            root = page.append(Entry(17, len(self.pages)-1, slot, slot, value))
        selectors = sum(i << (i*self.bits) for i in range(self.b))
        return self._header(root, selectors)

    def set(self, slot, value):
        old, page = self.current, self.pages[-1]
        if len(page.entries) == 2*self.b:
            values = [page.entries[old.selected(j)].value for j in range(self.b)]
            values[slot] = value
            return self._base(values)
        before = self.ledger.calls
        ordinal = len(page.entries)
        root = page.append(Entry(old.node, old.page, ordinal, slot, value))
        lane = (2*self.b-1) << (slot*self.bits)
        selectors = (old.selectors & ~lane) | (ordinal << (slot*self.bits))
        result = self._header(root, selectors)
        assert self.ledger.calls-before == 4
        return result

    def prove(self, header, slot):
        page = self.pages[header.page]
        ordinal = header.selected(slot)
        return FieldProof(header, page.entries[ordinal], page.prove(header.prefix, ordinal))


def verify_field(commitment, slot, proof):
    h, e = proof.header, proof.entry
    if h.capacity not in (1, 2, 4, 8, 16) or not 0 <= slot < h.capacity:
        return False
    if not h.capacity <= h.prefix <= 2*h.capacity or len(h.root) != 32:
        return False
    if not 0 <= h.selectors < 1 << (h.capacity*(2*h.capacity-1).bit_length()):
        return False
    if digest(b'header', h.encode()) != commitment:
        return False
    ordinal = h.selected(slot)
    if (e.node, e.page, e.ordinal, e.slot) != (h.node, h.page, ordinal, slot):
        return False
    return verify_position(h.root, h.prefix, ordinal, e, proof.position)


def flipped(data):
    return bytes([data[0] ^ 1])+data[1:]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('Run without -O; assertions are the diagnostic.')
    # Exhaust all historical positions through 256 appends after the archive
    # has grown. This detects rank-boundary errors and latest-root substitution.
    ledger, sequence = HashLedger(), None
    sequence = SkewArchive(ledger)
    for ordinal in range(256):
        sequence.append(Entry(0, 0, ordinal, ordinal % 8, ordinal*3))
    positions, maximum_steps = 0, 0
    for prefix in range(1, 257):
        root = sequence.heads[prefix].hashed
        for ordinal in range(prefix):
            proof = sequence.prove(prefix, ordinal)
            assert verify_position(root, prefix, ordinal, sequence.entries[ordinal], proof)
            maximum_steps = max(maximum_steps, len(proof.lists)+len(proof.trees))
            positions += 1
    assert ledger.calls == 3*256 and sequence.nodes == 2*256
    rng = random.Random(15112026)
    fields = rejected = stale = 0
    scenarios = []
    for b in (1, 2, 4, 8, 16):
        pages = Pages(b)
        oracle, snapshots = [0]*b, [(pages.headers[0], (0,)*b)]
        for step in range(1, 97):
            slot = 0 if step % 3 else rng.randrange(b)
            oracle[slot] = step
            snapshots.append((pages.set(slot, step), tuple(oracle)))
        for (header, commitment), values in snapshots:
            for slot, expected in enumerate(values):
                p = pages.prove(header, slot)
                assert p.entry.value == expected and verify_field(commitment, slot, p)
                fields += 1
                attacks = [
                    replace(p, entry=replace(p.entry, value=expected+1)),
                    replace(p, entry=replace(p.entry, page=p.entry.page+1)),
                    replace(p, header=replace(header, prefix=header.prefix+1)),
                    replace(p, header=replace(header, selectors=header.selectors ^ 1)),
                    replace(p, position=replace(p.position, trees=p.position.trees[:-1])),
                    replace(p, position=replace(p.position, lists=p.position.lists+(p.position.lists[0],))),
                    replace(p, position=replace(p.position, trees=(flipped(p.position.trees[0]),)+p.position.trees[1:])),
                ]
                for attack in attacks:
                    assert not verify_field(commitment, slot, attack)
                    rejected += 1
                page = pages.pages[header.page]
                for old in page.entries[:header.prefix]:
                    if old.slot == slot and old.ordinal != header.selected(slot):
                        genuine = page.prove(header.prefix, old.ordinal)
                        assert verify_position(header.root, header.prefix, old.ordinal, old, genuine)
                        assert not verify_field(commitment, slot, FieldProof(header, old, genuine))
                        stale += 1
                        break
        entries = sum(len(p.entries) for p in pages.pages)
        assert pages.ledger.calls == 3*entries+len(pages.headers)
        scenarios.append({'capacity': b, 'pages': len(pages.pages), 'entries': entries,
                          'headers': len(pages.headers), 'build_hash_calls': pages.ledger.calls,
                          'build_hash_input_bytes': pages.ledger.input_bytes})
    result = {'scope': 'local SHA-256 correctness and counted work; no timing/security claim',
              'source_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'historical_position_checks': positions, 'max_position_steps': maximum_steps,
              'selected_field_checks': fields, 'malformed_rejections': rejected,
              'genuine_stale_entry_rejections': stale, 'scenarios': scenarios}
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps({'passed': True, **{k: v for k, v in result.items() if k not in
                                      ('source_sha256', 'scenarios', 'scope')}}))


if __name__ == '__main__':
    main()
