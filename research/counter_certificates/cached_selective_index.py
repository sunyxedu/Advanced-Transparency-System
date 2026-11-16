"""Cached selective upper nodes with exact root-only Merkle block audits.

Typed diagnostic for the stated word/hash ledger. Private predecessor and
archive dictionaries remain oracles. Original source semantics, signatures,
byte streaming and durable recovery are outside this index component.
"""

from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass

import check_selective_buffer_tree as radix
import check_selective_packed_buffer as packed
import check_selective_retention as retained
import merkle_ordinal_block as block
import selective_node_journal as undo


UPPER = b'cached-selective-upper/v1'
LEAF = b'cached-selective-leaf/v1'


class BlockProfile:
    """Same physical words/digests as the enclosing packed profile."""
    value, leaf, branch = block.Profile.value, block.Profile.leaf, block.Profile.branch

    def __init__(self, p):
        self.p, self.height, self.bits = p, p.cut, 8*p.word_bytes
        self.digest_bytes, self.limit = p.digest_bytes, p.limit-1
        roots = [self.leaf(None)]
        for height in range(1, self.height+1):
            roots.append(self.branch(height, roots[-1], roots[-1]))
        self.empty = tuple(roots)

    def hash(self, tag, body, work=None):
        tag = b'cached-selective-ordinal/v1/'+tag
        if work is not None:
            work['hash_calls'] += 1
            work['hash_input_bytes'] += len(packed.DOMAIN)+len(self.p.identity)+len(tag)+1+len(body)
        return self.p.hash(tag, body)


class Profile(packed.Profile):
    def __init__(self, context, degree, packing, cut, address_bits=24):
        assert type(context) is bytes and len(context) == 32
        assert type(address_bits) is int and 8 <= address_bits <= 56
        assert type(cut) is int and 1 <= cut < address_bits
        assert type(degree) is int and type(packing) is int
        self.setup_hashes, self.building = 0, True
        super().__init__(degree, packing)
        assert 1 << cut >= degree and 8*self.word_bytes >= address_bits
        self.cut, self.block_size, self.counter_limit = cut, 1 << cut, (1 << address_bits)-1
        self.identity += b'\0cached-selective-block-profile/v1\0'+context+bytes((cut, address_bits))
        self.nil = self.hash(b'nil', b'')
        self.id = self.hash(b'profile-id', b'')
        self.spans, self.radix_shifts = [self.block_size], [cut]
        bits = degree.bit_length()-1
        while self.spans[-1]*degree <= 1 << address_bits:
            self.spans.append(self.spans[-1]*degree)
            self.radix_shifts.append(self.radix_shifts[-1]+bits)
        self.spans, self.radix_shifts = tuple(self.spans), tuple(self.radix_shifts)
        self.block = BlockProfile(self)
        self.building = False

    def hash(self, tag, body):
        if self.building:
            self.setup_hashes += 1
        return super().hash(tag, body)


class Ledger(retained.BASE_LEDGER):
    def __init__(self, p, work, archive):
        super().__init__(p)
        self.work, self.archive = work, archive

    def hash(self, tag, body):
        before = self.bytes
        value = super().hash(tag, body)
        self.work['hash_calls'] += 1
        self.work['hash_input_bytes'] += self.bytes-before
        if self.archive is not None:
            self.archive.add(tag, body, value)
        return value


@contextmanager
def node_ledgers(index):
    previous = packed.Ledger
    packed.Ledger = lambda p: Ledger(p, index.work, index.objects)
    try:
        yield
    finally:
        packed.Ledger = previous


@dataclass(frozen=True)
class Pin:
    profile: bytes
    rows: int
    slots: int
    height: int
    root: radix.Ref

    def commitment(self, p):
        return p.hash(b'cached-selective-pin/v1', self.profile+
                      p.words(self.rows, self.slots, self.height)+self.root.encode(p))


def checked_pin(p, pin):
    assert type(pin) is Pin and type(pin.profile) is bytes and pin.profile == p.id
    assert all(type(x) is int and 0 <= x < p.counter_limit for x in (pin.rows, pin.slots, pin.height))
    assert pin.slots <= pin.rows and pin.height < len(p.spans)
    assert pin.slots <= p.spans[pin.height]
    assert pin.height == 0 or pin.slots > p.spans[pin.height-1]
    assert radix.valid_ref(p, pin.root)
    assert pin.root.owner < p.counter_limit and pin.root.hid < p.counter_limit


@dataclass(frozen=True)
class LeafHeader:
    owner: int
    hid: int
    lo: int
    span: int
    highwater: int
    height: int
    root: bytes

    def encode(self, p):
        return p.words(self.owner, self.hid, self.lo, self.span, self.highwater, self.height)+self.root


def leaf_header(p, body):
    reader = retained.Reader(p, body)
    result = LeafHeader(*reader.words(6), reader.digest())
    reader.done()
    return result


@dataclass
class Leaf:
    owner: int
    lo: int
    span: int
    pin: block.Pin
    store: object = None
    level: int = 0
    highwater: int = 0
    ref: object = None


@dataclass(frozen=True)
class Bottom:
    owner: int
    lo: int
    span: int
    update: block.Update


@dataclass(frozen=True)
class Update:
    before: Pin
    after: Pin
    bottom: object


class Transaction:
    def __init__(self, index):
        self.index = index
        self.old = index.root, index.rows, index.slots, index.next_header, len(index.nodes)
        self.journals, self.leaves, self.events = [], [], Counter()
        self.bottom = None

    def upper(self, node):
        assert all(j is not node.journal for j in self.journals)
        node.journal.begin()
        self.journals.append(node.journal)

    def leaf(self, node):
        if any(x[0] is node for x in self.leaves):
            return
        extra = None if node.store is None else (node.store.pin, node.store.tree, len(node.store.versions))
        self.leaves.append((node, node.span, node.pin, node.highwater, node.ref, extra))

    def finish(self, accepted):
        index = self.index
        index.work['journal_records'] += sum(len(j.undo) for j in self.journals)
        index.work['maximum_live_journal_records'] = max(index.work['maximum_live_journal_records'],
                                                        sum(len(j.undo) for j in self.journals))
        index.work['maximum_touched_upper_nodes'] = max(index.work['maximum_touched_upper_nodes'], len(self.journals))
        if accepted:
            for journal in self.journals:
                journal.commit()
            index.commit_leaves(self.leaves)
            index.events.update(self.events)
            return
        for journal in reversed(self.journals):
            journal.rollback()
        for node, span, pin, highwater, ref, extra in self.leaves:
            node.span, node.pin, node.highwater, node.ref = span, pin, highwater, ref
            if extra is not None:
                node.store.pin, node.store.tree = extra[:2]
                del node.store.versions[extra[2]:]
        index.root, index.rows, index.slots, index.next_header, count = self.old
        del index.nodes[count:]
        if index.block_versions is not None:
            del index.block_versions[index.next_header:]


@dataclass(frozen=True)
class Prepared:
    owner: object
    transaction: Transaction
    after: Pin


class Index:
    store_type, ledger_type = retained.Store, Ledger
    node_type, journal_type = radix.Node, undo.Journal

    def __init__(self, profile, provider):
        self.p, self.provider = profile, provider
        self.objects = self.store_type(profile) if provider else None
        self.block_versions = [] if provider else None
        self.work, self.events = Counter(), Counter()
        self.ledger = self.ledger_type(profile, self.work, self.objects)
        self.nodes, self.rows, self.slots, self.next_header = [], 0, 0, 0
        self.pending, self.poisoned, self.detached = None, False, False
        self.root = self.new_leaf(0, 1)
        self.pin = self.internal_pin()

    def node_ledgers(self):
        return node_ledgers(self)

    def make_archive(self, objects, block_versions):
        return Archive(self.p, objects, block_versions)

    def block_store(self, height):
        return block.Store(self.p.block, height)

    def record_version(self, value):
        assert len(self.block_versions) == self.next_header
        self.block_versions.append(value)

    def commit_leaves(self, leaves):
        """Retention backends may release old private roots after commit."""

    def internal_pin(self):
        result = Pin(self.p.id, self.rows, self.slots, self.root.level, self.root.ref)
        checked_pin(self.p, result)
        return result

    def snapshot(self):
        assert self.pending is None and not self.poisoned and not self.detached
        return self.pin

    def emit_leaf(self, node):
        header = LeafHeader(node.owner, self.next_header, node.lo, node.span,
                            node.highwater, node.pin.height, node.pin.root)
        node.ref = radix.Ref(node.owner, self.next_header, self.ledger.hash(LEAF, header.encode(self.p)))
        if self.provider:
            self.record_version((node.store, len(node.store.versions)-1))
        self.next_header += 1

    def emit_upper(self, node):
        short, long = node.pending.checkpoints[-1], node.directory.checkpoints[-1]
        header = radix.NodeHeader(node.owner, self.next_header, node.level, node.lo, node.span,
                                  node.highwater, short[1].serial, short[0], long[1].serial, long[0])
        node.ref = radix.Ref(node.owner, self.next_header, self.ledger.hash(UPPER, header.encode(self.p)))
        if self.provider:
            self.record_version(None)
        self.next_header += 1
        undo.compact(node)

    def new_leaf(self, lo, span):
        height = span.bit_length()-1
        store = self.block_store(height) if self.provider else None
        node = Leaf(len(self.nodes), lo, span, block.Pin(height, self.p.block.empty[height]), store)
        self.nodes.append(node)
        self.work['leaf_creations'] += 1
        self.emit_leaf(node)
        return node

    def new_upper(self, level, lo, inherited=None):
        with self.node_ledgers():
            node = self.node_type(self.p, len(self.nodes), level, lo, self.p.spans[level], inherited)
        node.journal = self.journal_type(node)
        self.work['initial_wrapped_cells'] += node.journal.work['initial_wrapped_cells']
        self.nodes.append(node)
        self.work['upper_creations'] += 1
        self.emit_upper(node)
        return node

    def receive(self, node, incoming, tx, supplied, fault, root=False):
        p = self.p
        assert len(incoming) == (1 if root else p.t)
        assert len({key for key, row in incoming}) == len(incoming)
        assert all(node.lo <= key < node.lo+node.span and 0 <= row <= self.rows for key, row in incoming)
        if not root:
            assert [row for key, row in incoming] == sorted(row for key, row in incoming)
            assert incoming[0][1] >= node.highwater
        if type(node) is Leaf:
            tx.leaf(node)
            assert tx.bottom is None
            height = node.span.bit_length()-1
            changes = tuple((key-node.lo, row) for key, row in incoming)
            if self.provider:
                before_work = node.store.work.copy()
                packet = node.store.update(changes, height)
                for key in ('hash_calls', 'hash_input_bytes', 'allocated_nodes'):
                    self.work['bottom_'+key] += node.store.work[key]-before_work[key]
                frame = Bottom(node.owner, node.lo, node.span, packet)
                after = packet.after
            else:
                frame = supplied
                assert type(frame) is Bottom
                assert all(type(x) is int for x in (frame.owner, frame.lo, frame.span))
                assert (frame.owner, frame.lo, frame.span) == (node.owner, node.lo, node.span)
                packet = frame.update
                assert type(packet) is block.Update
                block.checked(p.block, packet.before)
                block.checked(p.block, packet.after)
                assert packet.before == node.pin
                after = block.compute(p.block, node.pin, height, changes, packet.witness, self.work)
                assert after == packet.after
            node.pin = after
            node.highwater = max(node.highwater, max(row+1 for key, row in incoming))
            self.emit_leaf(node)
            tx.bottom = frame
            tx.events['bottom_writes'] += len(incoming)
            tx.events['cold_root_writes' if root else 'bottom_batches'] += 1
            if fault == 'after_bottom':
                raise RuntimeError('injected failure after bottom computation')
            return
        tx.upper(node)
        tx.events['upper_receives'] += 1
        tx.events['upper_root_receives'] += int(root)
        before = node.pending.ledger.calls
        mutations = 0
        for key, row in incoming:
            if key in node.pending.handles:
                assert node.pending.values[node.pending.handles[key]].row < row
            node.pending.edit(key, row)
            digit = (key-node.lo)//(node.span//p.b)
            node.queues.touch(node.pending.handles[key], digit)
            node.highwater = max(node.highwater, row+1)
            mutations += 1
        if fault == 'after_upper':
            raise RuntimeError('injected failure after upper mutation')
        if node.pending.order.count > 2*p.b*p.t:
            digit, outgoing = node.queues.first, []
            assert digit is not None and node.queues.count[digit] >= p.t
            for _ in range(p.t):
                physical = node.queues.head[digit]
                value = node.pending.values[physical]
                outgoing.append((value.key, value.row))
                node.queues.remove(physical)
                node.pending.edit(value.key, None)
                mutations += 1
            tx.events['forwards'] += 1
            owner = node.children[digit]
            if owner is None:
                lo = node.lo+digit*(node.span//p.b)
                child = (self.new_leaf(lo, p.block_size) if node.level == 1 else
                         self.new_upper(node.level-1, lo))
                node.children[digit] = child.owner
                if fault == 'after_create':
                    raise RuntimeError('injected failure after child creation')
            else:
                child = self.nodes[owner]
                assert node.directory.values[digit] == child.ref
            self.receive(child, tuple(outgoing), tx, supplied, fault)
            node.directory.set(digit, child.ref)
        node.pending.capture()
        assert mutations <= 2*p.t and node.pending.ledger.calls-before <= 40
        assert node.pending.order.count <= 2*p.b*p.t
        tx.events['upper_mutations'] += mutations
        self.emit_upper(node)

    def run(self, slot, tx, supplied=None, fault=None):
        p = self.p
        assert type(slot) is int and 0 <= slot <= self.slots and slot < p.spans[-1]
        assert self.rows+1 < p.counter_limit
        assert self.next_header+2*(self.root.level+3)+8 < p.counter_limit
        old_nodes = len(self.nodes)
        if slot >= self.root.span:
            if type(self.root) is Leaf and self.root.span < p.block_size:
                tx.leaf(self.root)
                self.root.span *= 2
                tx.events['cold_growths'] += 1
            else:
                self.root = self.new_upper(self.root.level+1, 0, self.root)
                tx.events['upper_growths'] += 1
                if fault == 'after_create':
                    raise RuntimeError('injected failure after root promotion')
        self.receive(self.root, ((slot, self.rows),), tx, supplied, fault, root=True)
        self.rows += 1
        self.slots += int(slot == self.slots)
        assert len(self.nodes)-old_nodes <= 1
        return self.internal_pin()


class Writer(Index):
    def __init__(self, profile):
        super().__init__(profile, True)

    def append(self, slot):
        assert self.pending is None and not self.poisoned and not self.detached
        assert type(slot) is int and 0 <= slot <= self.slots and slot < self.p.spans[-1]
        before, tx = self.pin, Transaction(self)
        try:
            after = self.run(slot, tx)
            packet = Update(before, after, tx.bottom)
            tx.finish(True)
            self.pin = after
            return packet
        except Exception:
            tx.finish(False)
            self.poisoned = True
            raise

    def detach(self):
        assert self.pending is None and not self.detached
        for node in self.nodes:
            if type(node) is Leaf:
                node.store.detach()
        archive = self.make_archive(self.objects, tuple(self.block_versions))
        self.nodes = self.root = self.objects = self.block_versions = None
        self.detached = True
        return archive


class Auditor(Index):
    def __init__(self, profile):
        super().__init__(profile, False)

    def prepare(self, slot, packet, fault=None):
        tx = None
        try:
            assert self.pending is None and not self.poisoned and not self.detached
            assert fault in (None, 'after_upper', 'after_bottom', 'after_create', 'before_commit')
            assert type(packet) is Update
            checked_pin(self.p, packet.before)
            checked_pin(self.p, packet.after)
            assert packet.before == self.pin
            tx = Transaction(self)
            after = self.run(slot, tx, packet.bottom, fault)
            assert (tx.bottom is None) == (packet.bottom is None)
            assert after == packet.after
            if fault == 'before_commit':
                raise RuntimeError('injected failure before pin installation')
            self.pending = Prepared(self, tx, after)
            return self.pending
        except Exception:
            if tx is not None:
                tx.finish(False)
            self.work['rejected_attempts'] += 1
            return None

    def commit(self, plan):
        assert type(plan) is Prepared and plan.owner is self and self.pending is plan
        plan.transaction.finish(True)
        self.pin, self.pending = plan.after, None

    def abort(self, plan):
        assert type(plan) is Prepared and plan.owner is self and self.pending is plan
        plan.transaction.finish(False)
        self.pending = None

    def advance(self, slot, packet, fault=None):
        plan = self.prepare(slot, packet, fault)
        if plan is None:
            return False
        self.commit(plan)
        return True


@dataclass(frozen=True)
class LeafOpening:
    header: LeafHeader
    witness: block.Witness


@dataclass(frozen=True)
class Proof:
    pin: Pin
    steps: tuple
    leaf: object = None


class Archive:
    upper_type = retained.Archive

    def __init__(self, p, objects, block_versions):
        self.p, self.objects, self.block_versions = p, objects, block_versions
        self.upper = self.upper_type(objects, p.spans)

    def pending_row(self, local, slot):
        if len(local.openings) == 1:
            field = self.upper.short_probe(local.header, local.openings[0].rank)
            if field.key == slot:
                return field.row
        return None

    def bottom_witness(self, header, positions, work):
        store, version = self.block_versions[header.hid]
        assert store.versions[version][0] == block.Pin(header.height, header.root)
        return store.opening(version, positions, work)

    def prove(self, pin, slot, work=None):
        checked_pin(self.p, pin)
        assert type(slot) is int and 0 <= slot < self.p.counter_limit
        if slot >= pin.slots:
            return Proof(pin, ())
        ref, level, steps = pin.root, pin.height, []
        while level:
            header = retained.node_header(self.p, self.objects.get(ref.root, UPPER).body)
            assert (header.owner, header.hid) == (ref.owner, ref.hid)
            local = self.upper.short_query(header.pending_root, slot)
            if self.pending_row(local, slot) is not None:
                steps.append(radix.Step(header, local, None))
                return Proof(pin, tuple(steps))
            digit = (slot-header.lo)//(header.span//self.p.b)
            opening = self.upper.long_opening(header.directory_root, digit)
            steps.append(radix.Step(header, local, opening))
            ref = opening.field.child
            assert ref is not None
            level -= 1
        header = leaf_header(self.p, self.objects.get(ref.root, LEAF).body)
        assert (header.owner, header.hid) == (ref.owner, ref.hid)
        witness = self.bottom_witness(header, (slot-header.lo,), work)
        return Proof(pin, tuple(steps), LeafOpening(header, witness))


def verify(p, pin, slot, proof, work=None, pending_verifier=packed.verify):
    try:
        checked_pin(p, pin)
        assert type(slot) is int and 0 <= slot < p.counter_limit
        assert type(proof) is Proof and proof.pin == pin and type(proof.steps) is tuple
        checked_pin(p, proof.pin)
        if slot >= pin.slots:
            return (not proof.steps and proof.leaf is None), None
        assert len(proof.steps) <= pin.height
        ref, level, lo = pin.root, pin.height, 0
        for number, step in enumerate(proof.steps):
            assert level > 0 and type(step) is radix.Step and type(step.node) is radix.NodeHeader
            h = step.node
            numbers = (h.owner, h.hid, h.level, h.lo, h.span, h.highwater, h.pending_serial, h.directory_serial)
            assert all(packed.integer(x, p.limit) for x in numbers)
            assert (h.owner, h.hid, h.level, h.lo, h.span) == (ref.owner, ref.hid, level, lo, p.spans[level])
            assert 0 < h.highwater <= pin.rows
            assert all(type(x) is bytes and len(x) == p.digest_bytes for x in (h.pending_root, h.directory_root))
            assert p.hash(UPPER, h.encode(p)) == ref.root
            ok, row = pending_verifier(p, h.pending_root, slot, step.pending)
            assert ok and (step.pending.header.owner, step.pending.header.serial) == (h.owner, h.pending_serial)
            if row is not None:
                assert number == len(proof.steps)-1 and step.directory is None and proof.leaf is None
                assert type(row) is int and 0 <= row < h.highwater
                return True, row
            digit = (slot-lo)//p.spans[level-1]
            ok, child = radix.verify_directory(p, h.directory_root, h.owner, h.directory_serial, digit, step.directory)
            assert ok and child is not None
            lo += digit*p.spans[level-1]
            level -= 1
            ref = child
        assert level == 0 and type(proof.leaf) is LeafOpening
        h = proof.leaf.header
        assert type(h) is LeafHeader
        assert all(packed.integer(x, p.limit) for x in (h.owner, h.hid, h.lo, h.span, h.highwater, h.height))
        span = p.block_size if pin.height else 1 << (max(1, pin.slots)-1).bit_length()
        assert (h.owner, h.hid, h.lo, h.span) == (ref.owner, ref.hid, lo, span)
        assert h.height == span.bit_length()-1 and 0 < h.highwater <= pin.rows
        assert type(h.root) is bytes and len(h.root) == p.digest_bytes
        assert p.hash(LEAF, h.encode(p)) == ref.root
        ok, values = block.read(p.block, block.Pin(h.height, h.root), (slot-lo,), proof.leaf.witness, work)
        assert ok and type(values[0]) is int and 0 <= values[0] < h.highwater
        return True, values[0]
    except (AssertionError, AttributeError, IndexError, KeyError, TypeError, ValueError, OverflowError):
        return False, None
