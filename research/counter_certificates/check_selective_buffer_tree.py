#!/usr/bin/env python3
"""Check a growing selective-buffer radix index with original-root queries.

Actual short/long page hashes and linked queues are exercised. The imported
pending map uses a private predecessor oracle. This is a typed stable-slot
index diagnostic, not a raw-log system, timing experiment or PQ parameter set.
Reference images, full scans and per-row movement counters are test oracles.
"""

import argparse
from collections import Counter
from dataclasses import dataclass, replace
import hashlib
import json
from pathlib import Path
import random

import check_selective_packed_buffer as packed


@dataclass(frozen=True)
class Ref:
    owner: int
    hid: int
    root: bytes

    def encode(self, p):
        return p.words(self.owner, self.hid)+self.root


def valid_ref(p, ref):
    return (type(ref) is Ref and packed.integer(ref.owner, p.limit) and
            packed.integer(ref.hid, p.limit) and type(ref.root) is bytes and
            len(ref.root) == p.digest_bytes)


@dataclass(frozen=True)
class LongField:
    owner: int
    page: int
    ordinal: int
    slot: int
    child: object

    def encode(self, p):
        ref = self.child or Ref(0, 0, p.nil)
        return (b'long-child-v1\x00'+p.words(self.owner, self.page, self.ordinal,
                                         self.slot, int(self.child is not None))+
                ref.encode(p))


@dataclass(frozen=True)
class LongPage:
    owner: int
    page: int
    prefix: int
    root: bytes

    def encode(self, p):
        return p.words(self.owner, self.page, self.prefix)+self.root


@dataclass(frozen=True)
class DirectoryHeader:
    owner: int
    serial: int
    present: int
    selectors: int
    pages: tuple

    def encode(self, p):
        return (p.words(self.owner, self.serial, self.present, self.selectors)+
                b''.join(page.encode(p) for page in self.pages))

    def selected(self, p, slot):
        value = (self.selectors >> (slot << p.shift)) & p.mask
        return value >> p.ordinal_bits, value & p.ordinal_mask


@dataclass(frozen=True)
class DirectoryOpening:
    header: DirectoryHeader
    field: LongField
    position: packed.Position


@dataclass(frozen=True)
class DirectoryArchive:
    pages: tuple
    checkpoints: tuple

    def open(self, p, serial, slot):
        header = self.checkpoints[serial][1]
        if not header.present & (1 << slot):
            return DirectoryOpening(header, None, None)
        code, ordinal = header.selected(p, slot)
        desc = header.pages[code]
        fields, heads = self.pages[desc.page]
        return DirectoryOpening(header, fields[ordinal],
                                packed.prove_position(heads[desc.prefix], desc.prefix, ordinal))


class Directory:
    def __init__(self, p, owner, initial):
        self.p, self.owner, self.ledger = p, owner, packed.Ledger(p)
        self.values = list(initial)
        assert len(self.values) == p.b
        self.pages, self.checkpoints = [], []
        self.present = self.selectors = self.cursor = self.cycles = self.edits = 0
        self.fresh = self.new_page()
        for slot, value in enumerate(self.values):
            if value is not None:
                self.present |= 1 << slot
                self.append(slot, value)
        self.base = self.descriptor()
        self.selectors &= p.ordinal_word
        self.fresh = self.new_page()
        self.capture()
        assert self.ledger.calls == 3*sum(x is not None for x in self.values)+1

    def new_page(self):
        page = packed.ChunkLog(self.ledger)
        self.pages.append(page)
        return len(self.pages)-1

    def descriptor(self):
        page = self.pages[self.fresh]
        head = page.heads[-1]
        return LongPage(self.owner, self.fresh, len(page.chunks), head.hashed if head else self.p.nil)

    def append(self, slot, value):
        p, page = self.p, self.pages[self.fresh]
        ordinal = len(page.chunks)
        assert ordinal < 2*p.b
        page.append(LongField(self.owner, self.fresh, ordinal, slot, value))
        offset = slot << p.shift
        self.selectors = ((self.selectors & ~(p.mask << offset)) |
                          ((ordinal | p.page_flag) << offset))

    def capture(self):
        h = DirectoryHeader(self.owner, len(self.checkpoints), self.present, self.selectors,
                            (self.base, self.descriptor()))
        self.checkpoints.append((self.ledger.hash(b'long-directory-v1', h.encode(self.p)), h))

    def set(self, slot, value):
        assert valid_ref(self.p, value)  # Child ownership is permanent once allocated.
        before = self.ledger.calls
        self.values[slot] = value
        self.present |= 1 << slot
        self.append(slot, value)
        for _ in range(4):
            if self.cursor == self.p.b:
                break
            if self.values[self.cursor] is not None:
                self.append(self.cursor, self.values[self.cursor])
            self.cursor += 1
        if self.cursor == self.p.b:
            self.base = self.descriptor()
            self.selectors &= self.p.ordinal_word
            self.fresh, self.cursor = self.new_page(), 0
            self.cycles += 1
        self.capture()
        self.edits += 1
        assert self.ledger.calls-before <= 16

    def detach(self):
        return DirectoryArchive(tuple((tuple(page.chunks), tuple(page.heads)) for page in self.pages),
                                tuple(self.checkpoints))

    def audit(self):
        h = self.checkpoints[-1][1]
        assert self.selectors >> (self.p.b << self.p.shift) == 0
        for slot, expected in enumerate(self.values):
            assert bool(self.present & (1 << slot)) == (expected is not None)
            if expected is None:
                continue
            code, ordinal = h.selected(self.p, slot)
            desc = h.pages[code]
            assert ordinal < desc.prefix
            field = self.pages[desc.page].chunks[ordinal]
            assert field.slot == slot and field.child == expected
        assert all(len(page.chunks) < 2*self.p.b for page in self.pages)


def verify_directory(p, root, owner, serial, slot, opening):
    if type(opening) is not DirectoryOpening or not packed.integer(slot, p.b):
        return False, None
    h = opening.header
    if type(h) is not DirectoryHeader or type(h.pages) is not tuple or len(h.pages) != 2:
        return False, None
    if not all(packed.integer(x, p.limit) for x in (h.owner, h.serial, h.present, h.selectors)):
        return False, None
    if (h.owner, h.serial) != (owner, serial) or h.selectors >> (p.b << p.shift) or h.present >> p.b:
        return False, None
    for desc in h.pages:
        if type(desc) is not LongPage:
            return False, None
        if not all(packed.integer(x, p.limit) for x in (desc.owner, desc.page, desc.prefix)):
            return False, None
        if desc.owner != owner or desc.prefix >= 2*p.b:
            return False, None
        if type(desc.root) is not bytes or len(desc.root) != p.digest_bytes:
            return False, None
        if not desc.prefix and desc.root != p.nil:
            return False, None
    if h.pages[0].page == h.pages[1].page:
        return False, None
    if p.hash(b'long-directory-v1', h.encode(p)) != root:
        return False, None
    if not h.present & (1 << slot):
        return opening.field is None and opening.position is None, None
    code, ordinal = h.selected(p, slot)
    if code not in (0, 1):
        return False, None
    desc, field = h.pages[code], opening.field
    if ordinal >= desc.prefix or type(field) is not LongField:
        return False, None
    fields = (field.owner, field.page, field.ordinal, field.slot)
    if not all(packed.integer(x, p.limit) for x in fields):
        return False, None
    if fields != (owner, desc.page, ordinal, slot):
        return False, None
    if field.child is not None and not valid_ref(p, field.child):
        return False, None
    if not packed.verify_position(p, desc.root, desc.prefix, ordinal, field, opening.position):
        return False, None
    return True, field.child


class Queues:
    """Direct-address linked queues; invariant scans live only in audit()."""

    def __init__(self, p):
        self.p = p
        self.next, self.prev, self.bucket = [None]*p.p, [None]*p.p, [None]*p.p
        self.head, self.tail, self.count = [None]*p.b, [None]*p.b, [0]*p.b
        self.enext, self.eprev = [None]*p.b, [None]*p.b
        self.first = self.last = None
        self.operations = 0

    def eligible_add(self, child):
        self.eprev[child], self.enext[child] = self.last, None
        if self.last is None:
            self.first = child
        else:
            self.enext[self.last] = child
        self.last = child
        self.operations += 1

    def eligible_remove(self, child):
        prev, next_ = self.eprev[child], self.enext[child]
        if prev is None:
            self.first = next_
        else:
            self.enext[prev] = next_
        if next_ is None:
            self.last = prev
        else:
            self.eprev[next_] = prev
        self.eprev[child] = self.enext[child] = None
        self.operations += 1

    def unlink(self, slot, child):
        prev, next_ = self.prev[slot], self.next[slot]
        if prev is None:
            self.head[child] = next_
        else:
            self.next[prev] = next_
        if next_ is None:
            self.tail[child] = prev
        else:
            self.prev[next_] = prev
        self.prev[slot] = self.next[slot] = None
        self.operations += 1

    def link(self, slot, child):
        self.prev[slot], self.next[slot] = self.tail[child], None
        if self.tail[child] is None:
            self.head[child] = slot
        else:
            self.next[self.tail[child]] = slot
        self.tail[child] = slot
        self.operations += 1

    def touch(self, slot, child):
        if self.bucket[slot] is None:
            self.bucket[slot] = child
            self.count[child] += 1
            if self.count[child] == self.p.t:
                self.eligible_add(child)
        else:
            assert self.bucket[slot] == child
            self.unlink(slot, child)
        self.link(slot, child)

    def remove(self, slot):
        child = self.bucket[slot]
        assert child is not None
        self.unlink(slot, child)
        if self.count[child] == self.p.t:
            self.eligible_remove(child)
        self.count[child] -= 1
        self.bucket[slot] = None

    def audit(self, handles, route):
        seen = set()
        for child in range(self.p.b):
            slot, previous, count = self.head[child], None, 0
            while slot is not None:
                assert slot not in seen and self.prev[slot] == previous
                assert self.bucket[slot] == child and route(slot) == child
                seen.add(slot)
                count += 1
                previous, slot = slot, self.next[slot]
            assert count == self.count[child] and previous == self.tail[child]
        assert seen == set(handles)
        eligible, child, previous = set(), self.first, None
        while child is not None:
            assert child not in eligible and self.eprev[child] == previous
            eligible.add(child)
            previous, child = child, self.enext[child]
        assert previous == self.last
        assert eligible == {i for i, count in enumerate(self.count) if count >= self.p.t}


@dataclass(frozen=True)
class NodeHeader:
    owner: int
    hid: int
    level: int
    lo: int
    span: int
    highwater: int
    pending_serial: int
    pending_root: bytes
    directory_serial: int
    directory_root: bytes

    def encode(self, p):
        return (p.words(self.owner, self.hid, self.level, self.lo, self.span,
                        self.highwater, self.pending_serial, self.directory_serial)+
                self.pending_root+self.directory_root)


@dataclass(frozen=True)
class Checkpoint:
    publication: int
    assignments: int
    distinct: int
    height: int
    root: Ref

    def encode(self, p):
        return p.words(self.publication, self.assignments, self.distinct, self.height)+self.root.encode(p)


@dataclass(frozen=True)
class Step:
    node: NodeHeader
    pending: packed.Query
    directory: object


@dataclass(frozen=True)
class Proof:
    checkpoint: Checkpoint
    steps: tuple


class Node:
    def __init__(self, p, owner, level, lo, span, inherited):
        self.owner, self.level, self.lo, self.span = owner, level, lo, span
        self.pending, self.queues = packed.Pending(p, owner), Queues(p)
        self.children = [None]*p.b
        initial = [None]*p.b
        self.highwater = 0
        if inherited is not None:
            self.children[0] = inherited.owner
            initial[0], self.highwater = inherited.ref, inherited.highwater
        self.directory = Directory(p, owner, initial)
        self.ref = None


class Index:
    def __init__(self, b, t):
        self.p = packed.Profile(b, t)
        self.bits = b.bit_length()-1
        self.spans = [1]
        self.p.radix_shifts = [0]
        while self.spans[-1] << self.bits < self.p.limit:
            self.spans.append(self.spans[-1] << self.bits)
            self.p.radix_shifts.append(self.p.radix_shifts[-1]+self.bits)
        self.p.radix_shifts = tuple(self.p.radix_shifts)
        self.ledger = packed.Ledger(self.p)
        self.nodes, self.headers, self.checkpoints = [], [], []
        self.events = Counter()
        self.rows = self.distinct = 0
        # Per-row accounting and full images are instrumentation, not runtime state bounds.
        self.origin_heights, self.moves, self.root_refs = [], Counter(), []
        self.source_slots, self.mixed_headers = [], set()
        self.mixed_witness = None
        self.root = self.new_node(0, 0, None)
        self.publish()

    def new_node(self, level, lo, inherited):
        node = Node(self.p, len(self.nodes), level, lo, self.spans[level], inherited)
        self.nodes.append(node)
        self.emit(node)
        self.events['nodes_created'] += 1
        return node

    def emit(self, node):
        short = node.pending.checkpoints[-1]
        long = node.directory.checkpoints[-1]
        h = NodeHeader(node.owner, len(self.headers), node.level, node.lo, node.span,
                       node.highwater, short[1].serial, short[0], long[1].serial, long[0])
        root = self.ledger.hash(b'selective-radix-node-v1', h.encode(self.p))
        self.headers.append(h)
        node.ref = Ref(node.owner, h.hid, root)

    def route(self, node, key):
        if node.level == 0:
            return 0  # This node can never overflow its one-slot interval.
        return ((key-node.lo) >> self.p.radix_shifts[node.level-1]) & (self.p.b-1)

    def receive(self, node, incoming, root=False):
        p = self.p
        assert len(incoming) == (1 if root else p.t)
        assert len({key for key, row in incoming}) == len(incoming)
        assert all(node.lo <= key < node.lo+node.span for key, row in incoming)
        before = node.pending.ledger.calls
        before_entries = node.pending.events['short_entries']
        mutations = 0
        if not root:
            assert [row for key, row in incoming] == sorted(row for key, row in incoming)
            assert incoming[0][1] >= node.highwater
            self.events['chronological_internal_batches'] += 1
        self.events['receives'] += 1
        self.events['received_pairs'] += len(incoming)
        for key, row in incoming:
            if key in node.pending.handles:
                assert node.pending.values[node.pending.handles[key]].row < row
            node.pending.edit(key, row)
            node.queues.touch(node.pending.handles[key], self.route(node, key))
            node.highwater = max(node.highwater, row+1)
            mutations += 1
        if node.pending.order.count > 2*p.b*p.t:
            assert node.level > 0
            digit = node.queues.first
            assert digit is not None and node.queues.count[digit] >= p.t
            outgoing = []
            for _ in range(p.t):
                slot = node.queues.head[digit]
                field = node.pending.values[slot]
                outgoing.append((field.key, field.row))
                node.queues.remove(slot)
                node.pending.edit(field.key, None)
                mutations += 1
                self.moves[field.row] += 1
                assert self.moves[field.row] <= self.origin_heights[field.row]
            self.events['forwards'] += 1
            self.events['forwarded_pairs'] += p.t
            child_id = node.children[digit]
            if child_id is None:
                child = self.new_node(node.level-1, node.lo+(digit << p.radix_shifts[node.level-1]), None)
                node.children[digit] = child.owner
            else:
                child = self.nodes[child_id]
                assert node.directory.values[digit] == child.ref
            self.receive(child, outgoing)
            node.directory.set(digit, child.ref)
        node.pending.capture()
        short_hashes = node.pending.ledger.calls-before
        assert short_hashes <= 40 and mutations <= 2*p.t
        assert node.pending.events['short_entries']-before_entries <= 5*mutations
        self.events['max_receive_short_hashes'] = max(self.events['max_receive_short_hashes'], short_hashes)
        self.events['local_mutations'] += mutations
        assert node.pending.order.count <= 2*p.b*p.t
        self.emit(node)

    def assign(self, slot):
        if not packed.integer(slot, self.p.limit) or slot > self.distinct:
            raise ValueError('stable slots must be allocated consecutively')
        if self.rows+1 >= self.p.limit or slot >= self.spans[-1]:
            raise ValueError('finite profile capacity exhausted')
        # Reserve all possible node/header/page IDs before mutating anything.
        # Local serials are bounded by global node headers; each local page
        # count is at most twice that number plus its constant initialization.
        reserve = (self.p.limit >> 3)-self.p.p-self.p.b-self.root.level-4
        if len(self.headers) > reserve:
            raise ValueError('finite historical ID capacity exhausted')
        before_nodes = len(self.nodes)
        if slot >= self.root.span:
            self.root = self.new_node(self.root.level+1, 0, self.root)
            self.events['root_growths'] += 1
        self.origin_heights.append(self.root.level)
        if slot == self.distinct:
            self.distinct += 1
        self.receive(self.root, ((slot, self.rows),), root=True)
        self.source_slots.append(slot)
        self.rows += 1
        assert len(self.nodes)-before_nodes <= 1
        self.root_refs.append(self.root.ref)

    def publish(self):
        if len(self.checkpoints) >= self.p.limit:
            raise ValueError('finite publication ordinal capacity exhausted')
        cp = Checkpoint(len(self.checkpoints), self.rows, self.distinct, self.root.level, self.root.ref)
        hashed = self.ledger.hash(b'selective-radix-checkpoint-v1', cp.encode(self.p))
        self.checkpoints.append((hashed, cp))
        self.events['publications'] += 1
        return len(self.checkpoints)-1

    def online_hashes(self):
        return self.ledger.calls+sum(n.pending.ledger.calls+n.directory.ledger.calls for n in self.nodes)

    def audit(self, expected):
        p, seen = self.p, set()

        def visit(node):
            assert node.owner not in seen
            seen.add(node.owner)
            node.pending.audit()
            node.directory.audit()
            node.queues.audit(node.pending.handles.values(),
                              lambda slot: self.route(node, node.pending.values[slot].key))
            image = {}
            for digit, child_id in enumerate(node.children):
                if child_id is None:
                    assert node.directory.values[digit] is None
                    continue
                child = self.nodes[child_id]
                assert child.level+1 == node.level
                assert child.lo == node.lo+digit*self.spans[child.level]
                assert node.directory.values[digit] == child.ref
                image.update(visit(child))
            for key, slot in node.pending.handles.items():
                row = node.pending.values[slot].row
                assert key not in image or row > image[key]
                image[key] = row
            assert all(node.lo <= key < node.lo+node.span for key in image)
            assert node.highwater == max(image.values(), default=-1)+1
            literal_prefix = {slot: row for row, slot in enumerate(self.source_slots[:node.highwater])
                              if node.lo <= slot < node.lo+node.span}
            if image != literal_prefix:
                self.mixed_headers.add(node.ref.hid)
                if self.mixed_witness is None:
                    differing = next(key for key in set(image) | set(literal_prefix)
                                     if image.get(key) != literal_prefix.get(key))
                    self.mixed_witness = {'node': node.owner, 'header': node.ref.hid,
                                          'highwater': node.highwater, 'slot': differing,
                                          'local_row': image.get(differing),
                                          'global_prefix_row': literal_prefix.get(differing)}
            return image

        assert visit(self.root) == expected
        assert len(seen) == len(self.nodes)
        assert len({(n.lo, n.level) for n in self.nodes}) == len(self.nodes)
        assert all(n.level > 0 or n.owner == 0 for n in self.nodes)
        e, f, q = self.events, self.events['forwards'], len(self.nodes)
        assert e['receives'] == self.rows+f
        assert e['received_pairs'] == self.rows+p.t*f
        assert e['forwarded_pairs'] == p.t*f == sum(self.moves.values())
        assert e['local_mutations'] == self.rows+2*p.t*f
        assert p.t*f <= sum(self.origin_heights)
        assert q <= 1+sum((self.distinct+s-1)//s for s in self.spans[1:self.root.level+1])
        bound = (15*p.b+3)*q+41*self.rows+57*f+len(self.checkpoints)
        assert self.online_hashes() <= bound
        assert sum(n.directory.edits for n in self.nodes) == f
        assert sum(n.queues.operations for n in self.nodes) <= 4*e['local_mutations']

    def detach(self):
        return Archive(self.p, tuple(self.spans), tuple(self.headers),
                       tuple(n.pending.detach() for n in self.nodes),
                       tuple(n.directory.detach() for n in self.nodes), tuple(self.checkpoints))


@dataclass(frozen=True)
class Archive:
    p: packed.Profile
    spans: tuple
    headers: tuple
    pending: tuple
    directories: tuple
    checkpoints: tuple

    def prove(self, checkpoint, slot):
        cp = self.checkpoints[checkpoint][1]
        if slot >= cp.distinct:
            return Proof(cp, ())
        ref, steps = cp.root, []
        while True:
            node = self.headers[ref.hid]
            local = self.pending[node.owner].query(node.pending_serial, slot)
            # Producer's old-key search result: no verifier or current index oracle.
            hit = None
            if len(local.openings) == 1:
                opening = local.openings[0]
                field = self.pending[node.owner].field(local.header, opening.rank)
                if field.key == slot:
                    hit = field.row
            if hit is not None:
                steps.append(Step(node, local, None))
                return Proof(cp, tuple(steps))
            digit = (slot-node.lo) >> self.p.radix_shifts[node.level-1]
            opening = self.directories[node.owner].open(self.p, node.directory_serial, digit)
            steps.append(Step(node, local, opening))
            ref = opening.field.child
            assert ref is not None


def verify(p, spans, root, slot, proof, pending_verifier=packed.verify):
    if not packed.integer(slot, p.limit) or type(proof) is not Proof or type(proof.steps) is not tuple:
        return False, None
    cp = proof.checkpoint
    if type(cp) is not Checkpoint or not valid_ref(p, cp.root):
        return False, None
    if not all(packed.integer(x, p.limit) for x in (cp.publication, cp.assignments, cp.distinct, cp.height)):
        return False, None
    if cp.height >= len(spans) or not cp.distinct <= cp.assignments or cp.distinct > spans[cp.height]:
        return False, None
    if cp.height and cp.distinct <= spans[cp.height-1]:
        return False, None
    if type(root) is not bytes or len(root) != p.digest_bytes:
        return False, None
    if p.hash(b'selective-radix-checkpoint-v1', cp.encode(p)) != root:
        return False, None
    if slot >= cp.distinct:
        return not proof.steps, None
    if not 1 <= len(proof.steps) <= cp.height+1:
        return False, None
    ref, level, lo = cp.root, cp.height, 0
    for i, step in enumerate(proof.steps):
        if type(step) is not Step or type(step.node) is not NodeHeader:
            return False, None
        h = step.node
        numbers = (h.owner, h.hid, h.level, h.lo, h.span, h.highwater, h.pending_serial, h.directory_serial)
        if not all(packed.integer(x, p.limit) for x in numbers):
            return False, None
        if (h.owner, h.hid, h.level, h.lo, h.span) != (ref.owner, ref.hid, level, lo, spans[level]):
            return False, None
        if h.highwater > cp.assignments or any(type(x) is not bytes or len(x) != p.digest_bytes
                                              for x in (h.pending_root, h.directory_root)):
            return False, None
        if p.hash(b'selective-radix-node-v1', h.encode(p)) != ref.root:
            return False, None
        ok, row = pending_verifier(p, h.pending_root, slot, step.pending)
        if not ok or (step.pending.header.owner, step.pending.header.serial) != (h.owner, h.pending_serial):
            return False, None
        if row is not None:
            return (i == len(proof.steps)-1 and step.directory is None and
                    row < h.highwater <= cp.assignments), row
        if level == 0:
            return False, None
        digit = (slot-lo) >> p.radix_shifts[level-1]
        ok, child = verify_directory(p, h.directory_root, h.owner, h.directory_serial, digit, step.directory)
        if not ok or child is None:
            return False, None
        lo += digit << p.radix_shifts[level-1]
        level -= 1
        ref = child
    return False, None


def proof_bodies(proof):
    count = 1  # checkpoint
    for step in proof.steps:
        count += 2  # node and pending-map headers
        for opening in step.pending.openings:
            count += 1
            if opening.position:
                count += len(opening.position.lists)+len(opening.position.trees)
        if step.directory is not None:
            count += 2+len(step.directory.position.lists)+len(step.directory.position.trees)
    return count


def tamper_checks(p, spans, root, slot, proof, counts):
    wrong_root = bytes([root[0] ^ 1])+root[1:]
    assert not verify(p, spans, wrong_root, slot, proof)[0]
    counts['wrong_checkpoint_rejected'] += 1
    bad = replace(proof, checkpoint=replace(proof.checkpoint, assignments=True))
    assert not verify(p, spans, root, slot, bad)[0]
    counts['malformed_checkpoint_rejected'] += 1
    if not proof.steps:
        return
    first = proof.steps[0]
    bad = replace(proof, steps=(replace(first, node=replace(first.node, lo=first.node.lo+1)),)+proof.steps[1:])
    assert not verify(p, spans, root, slot, bad)[0]
    counts['wrong_interval_rejected'] += 1
    final = proof.steps[-1]
    hit = final.pending.openings[0]
    code, ordinal = final.pending.header.selected(p, final.pending.header.slot(p, hit.rank))
    fields = list(hit.chunk.fields)
    at = ordinal % p.t
    fields[at] = replace(fields[at], row=fields[at].row ^ 1)
    changed = replace(hit, chunk=replace(hit.chunk, fields=tuple(fields)))
    bad_final = replace(final, pending=replace(final.pending, openings=(changed,)))
    assert not verify(p, spans, root, slot, replace(proof, steps=proof.steps[:-1]+(bad_final,)))[0]
    counts['wrong_old_row_rejected'] += 1
    if len(proof.steps) > 1:
        assert not verify(p, spans, root, slot, replace(proof, steps=proof.steps[:-1]))[0]
        counts['truncated_path_rejected'] += 1
        directory = first.directory
        changed_ref = replace(directory.field.child, hid=directory.field.child.hid+1)
        bad_dir = replace(directory, field=replace(directory.field, child=changed_ref))
        bad = replace(proof, steps=(replace(first, directory=bad_dir),)+proof.steps[1:])
        assert not verify(p, spans, root, slot, bad)[0]
        counts['wrong_child_reference_rejected'] += 1
        assert not verify(p, spans, root, slot, replace(proof, steps=tuple(reversed(proof.steps))))[0]
        counts['reversed_path_rejected'] += 1


def input_sequence(kind, distinct, rounds, seed):
    rng = random.Random(seed)
    result = list(range(distinct))
    for _ in range(rounds):
        order = list(range(distinct))
        if kind == 'reverse':
            order.reverse()
        elif kind == 'shuffle':
            rng.shuffle(order)
        elif kind == 'hot':
            order = [rng.randrange(min(4, distinct)) for _ in order]
        result.extend(order)
    return result


def check_boundaries():
    counts, cold_sizes = Counter(), []
    for b in (2, 4, 8, 16):
        index = Index(b, 1)
        index.assign(0)
        index.assign(1)
        index.publish()
        archive = index.detach()
        # Only immutable archives survive; physical fanout varies at r=2.
        del index
        proof = archive.prove(1, 0)
        assert verify(archive.p, archive.spans, archive.checkpoints[1][0], 0, proof) == (True, 0)
        cold_sizes.append(proof_bodies(proof))
        counts['cold_old_root_queries'] += 1
    assert len(set(cold_sizes)) == 1, cold_sizes

    p = packed.Profile(4, 2)
    directory = Directory(p, 9, [None]*p.b)
    values, images = [None]*p.b, [[None]*p.b]
    for step in range(3*p.b):
        slot = step % p.b
        ref = Ref(step, step+1, p.hash(b'boundary-child', p.words(step)))
        directory.set(slot, ref)
        values[slot] = ref
        images.append(values.copy())
    archive = directory.detach()
    del directory
    for serial, expected in enumerate(images):
        root = archive.checkpoints[serial][0]
        for slot in range(p.b):
            opening = archive.open(p, serial, slot)
            assert verify_directory(p, root, 9, serial, slot, opening) == (True, expected[slot])
            counts['old_directory_fields'] += 1
            bad = replace(opening, header=replace(opening.header, present=opening.header.present ^ (1 << slot)))
            assert not verify_directory(p, root, 9, serial, slot, bad)[0]
            counts['changed_presence_rejected'] += 1
            if opening.field is not None:
                assert not verify_directory(p, root, 9, serial, (slot+1) % p.b, opening)[0]
                counts['wrong_directory_slot_rejected'] += 1
                changed = replace(opening, field=replace(opening.field, owner=10))
                assert not verify_directory(p, root, 9, serial, slot, changed)[0]
                counts['wrong_directory_owner_rejected'] += 1
            else:
                assert opening.position is None
                counts['empty_directory_fields'] += 1

    class CountOnly:
        def __init__(self, length):
            self.length = length

        def __len__(self):
            return self.length

    index = Index(2, 1)
    saved_headers = index.headers
    # A logical counter fault fixture, not an allocation of 2^v objects.
    # p.limit/8 fits Python's signed __len__ range for this 64-bit profile.
    index.headers = CountOnly((index.p.limit >> 3)-index.p.p-index.p.b-index.root.level-3)
    before = (index.rows, index.distinct, len(index.nodes), index.ledger.calls, index.root.ref)
    try:
        index.assign(0)
        raise AssertionError('historical ID reservation failed')
    except ValueError as error:
        assert 'historical ID' in str(error)
    assert before == (index.rows, index.distinct, len(index.nodes), index.ledger.calls, index.root.ref)
    index.headers = saved_headers
    counts['historical_id_guard'] += 1
    saved_rows = index.rows
    index.rows = index.p.limit-1
    try:
        index.assign(0)
        raise AssertionError('row ordinal guard failed')
    except ValueError as error:
        assert 'profile capacity' in str(error)
    index.rows = saved_rows
    assert before == (index.rows, index.distinct, len(index.nodes), index.ledger.calls, index.root.ref)
    counts['row_ordinal_guard'] += 1
    return {'checks': dict(counts), 'cold_two_row_proof_bodies': cold_sizes}


def scenario(b, t, sequence, stride, label):
    index, expected, images = Index(b, t), {}, [{}]
    for row, slot in enumerate(sequence):
        index.assign(slot)
        expected[slot] = row
        if (row+1) % stride == 0:
            index.publish()
            images.append(expected.copy())
        if row < 8 or (row+1) % 31 == 0:
            index.audit(expected)
    if index.checkpoints[-1][1].assignments != index.rows:
        index.publish()
        images.append(expected.copy())
    index.publish()  # An empty publication must not mutate the index root.
    images.append(expected.copy())
    index.audit(expected)
    stamp = (index.rows, index.distinct, len(index.nodes), len(index.headers), index.online_hashes(), index.root.ref)
    for invalid in (True, -1, index.distinct+1, index.p.limit):
        try:
            index.assign(invalid)
            raise AssertionError('invalid assignment accepted')
        except ValueError:
            pass
        assert stamp == (index.rows, index.distinct, len(index.nodes), len(index.headers), index.online_hashes(), index.root.ref)
    archive, refs, p = index.detach(), tuple(index.root_refs), index.p
    counts = Counter()
    counts['invalid_assignments_rejected'] = 4
    stats = {'label': label, 'b': b, 't': t, 'stride': stride, 'R': index.rows,
             'D': index.distinct, 'height': index.root.level, 'E': len(index.checkpoints),
             'Q': len(index.nodes), 'F': index.events['forwards'],
             'online_hashes': index.online_hashes(), 'profile_setup_hashes': 1,
             'hash_upper_bound': ((15*b+3)*len(index.nodes)+41*index.rows+
                                  57*index.events['forwards']+len(index.checkpoints)),
             'sum_origin_heights': sum(index.origin_heights),
             'events': dict(index.events),
             'directory_cycles': sum(n.directory.cycles for n in index.nodes),
             'short_page_cycles': sum(n.pending.events['page_cycles'] for n in index.nodes),
             'queue_link_operations': sum(n.queues.operations for n in index.nodes),
             'mixed_local_images': len(index.mixed_headers),
             'mixed_witness': index.mixed_witness}
    del index  # All queries below have no current tree, queues or predecessors.
    for checkpoint, expected in enumerate(images):
        cp = archive.checkpoints[checkpoint][1]
        slots = {0, cp.distinct, cp.distinct+1}
        if cp.distinct:
            slots.update((cp.distinct-1, cp.distinct//2, cp.assignments % cp.distinct))
        if cp.assignments < 12 or checkpoint == len(images)-1:
            slots.update(range(cp.distinct))
        for slot in sorted(slots):
            proof = archive.prove(checkpoint, slot)
            root = archive.checkpoints[checkpoint][0]
            assert verify(p, archive.spans, root, slot, proof) == (True, expected.get(slot))
            counts['detached_old_queries'] += 1
            counts['nonroot_hits'] += len(proof.steps) > 1
            counts['max_depth'] = max(counts['max_depth'], len(proof.steps))
            bodies = proof_bodies(proof)
            per_level = 8+6*(5*b+1).bit_length()
            assert bodies <= 1+(cp.height+1)*per_level
            assert bodies <= 120*(cp.assignments+2).bit_length()
            counts['max_proof_bodies'] = max(counts['max_proof_bodies'], bodies)
            tamper_checks(p, archive.spans, root, slot, proof, counts)
    stats['checks'] = dict(counts)
    return stats, refs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path)
    parser.add_argument('--distinct', type=int, default=128)
    parser.add_argument('--rounds', type=int, default=2)
    args = parser.parse_args()
    boundaries = check_boundaries()
    results, schedules = [], 0
    for b, t in ((2, 1), (2, 2), (4, 1), (4, 2)):
        for kind in ('ascending', 'shuffle', 'hot'):
            sequence = input_sequence(kind, args.distinct, args.rounds, 718)
            first, roots = scenario(b, t, sequence, 7, kind)
            results.append(first)
            if kind == 'shuffle':
                second, second_roots = scenario(b, t, sequence, 1, kind+'-every-row')
                results.append(second)
                assert roots == second_roots
                schedules += len(roots)
    checks, events = Counter(), Counter()
    for result in results:
        for name, value in result['checks'].items():
            if name.startswith('max_'):
                checks[name] = max(checks[name], value)
            else:
                checks[name] += value
        for name, value in result['events'].items():
            if name.startswith('max_'):
                events[name] = max(events[name], value)
            else:
                events[name] += value
    assert checks['nonroot_hits'] and events['chronological_internal_batches']
    assert any(case['mixed_local_images'] for case in results)
    source = Path(__file__)
    result = {'scope': 'stable-slot index only; no native predecessor, raw replay, timing or concrete security',
              'source_sha256': hashlib.sha256(source.read_bytes()).hexdigest(),
              'packed_dependency_sha256': hashlib.sha256(Path(packed.__file__).read_bytes()).hexdigest(),
              'cases': len(results), 'same_prefix_roots_across_publication_schedules': schedules,
              'boundaries': boundaries, 'checks': dict(checks),
              'events': dict(events), 'fixtures': results}
    if args.out:
        args.out.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps({key: value for key, value in result.items() if key != 'fixtures'}, indent=2))


if __name__ == '__main__':
    main()
