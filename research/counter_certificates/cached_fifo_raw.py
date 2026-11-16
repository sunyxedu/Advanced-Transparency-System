"""Ordinary cached ordinal FIFO plus own-row blocks and original source roots.

Comparison diagnostic, not novel cryptography, durable quorum state or a
performance implementation. Full replay is used only by the external checker.
"""

from collections import Counter
from dataclasses import dataclass, replace
from hashlib import sha256
import json

import cached_binary_fifo as index
import cached_raw_audit as semantic
import cached_row_blocks as blocks
import check_selective_raw as raw
import fifo_buffer_archive as fifo
from check_known_gap_history import History, KnownGapMap
from linear_belt import Manager, Store
from word_trie_locator import WordTrie


class Suite:
    def __init__(self, original, profile, row_block_size):
        index.valid_profile(profile, 0)
        assert profile.bits >= original.w
        self.original, self.fifo = original, profile
        self.block = blocks.Profile(raw.hash_bytes(original.source_ctx), row_block_size, original.w)
        self.ctx = sha256(b'ats-cached-fifo-raw/v1\0'+raw.hash_bytes(original.source_ctx)+
                          profile.context).hexdigest()

    def __getattr__(self, name):
        return getattr(self.original, name)


@dataclass(frozen=True)
class Snapshot:
    context: str
    raw_count: int
    events: int
    raw_root: bytes
    row_root: bytes
    index: fifo.Pin

    @property
    def rows(self):
        return self.index.rows

    @property
    def slots(self):
        return self.index.slots

    def identity(self, unused_profile=None):
        counts = (self.raw_count, self.events, self.rows, self.slots, self.index.height)
        return sha256(b'ats-cached-fifo-source-checkpoint/v1\0'+raw.hash_bytes(self.context)+
                      self.index.profile.context+b''.join(x.to_bytes(8, 'big') for x in counts)+
                      self.raw_root+self.row_root+self.index.root).digest()


def snapshot(suite, raw_manager, rows, events, pin):
    assert rows.count == pin.rows == events+pin.slots
    return Snapshot(suite.ctx, raw_manager.count, events, raw_manager.root, rows.root, pin)


@dataclass(frozen=True)
class Old:
    slot: int
    ordinal: int
    index: index.Read
    row: blocks.Opening


@dataclass(frozen=True)
class Step:
    old: object
    update: object


class Producer(raw.Producer):
    def __init__(self, suite, mapper, cut):
        self.suite, self.mapper = suite, mapper
        self.raw, self.rows = Store(suite.raw, suite.limit), Store(suite.rows, suite.limit)
        self.current, self.postings = [raw.sentinel(suite.source_ctx)], [[]]
        self.locator, self.keys = WordTrie(256, 379, suite.w), KnownGapMap(256, suite.w)
        self.events, self.poisoned, self.pending, self.retention = 0, False, None, None
        self.accepted, self.roots, self.bindings, self.packets = {}, {}, [], []
        self.index, self.blocks = index.Writer(suite.fifo, cut), blocks.Provider(suite.block)
        self.assign(self.current[0])

    def assign(self, row):
        old = None
        if row['kind'] == 'event':
            if row['slot'] < self.index.slots:
                selected = row['slot']
            else:
                found = self.locator.locate(row['key'])
                selected = 0 if found.pred is None else found.pred.value.slot
            ordinal, payload = self.bindings[selected]
            actual, path = self.index.read_current(selected)
            proof = self.blocks.open(ordinal)
            assert actual == ordinal and proof.payload == payload
            old = Old(selected, ordinal, path, proof)
        ordinal, payload = self.rows.count, raw.canonical(row)
        self.rows.append(payload)
        self.blocks.append(payload)
        packet = self.index.append_proven(row['slot'])
        if row['slot'] == len(self.bindings):
            self.bindings.append((ordinal, payload))
        else:
            self.bindings[row['slot']] = ordinal, payload
        if row['kind'] != 'genesis':
            self.packets.append(Step(old, packet))

    def take_packets(self):
        packets, self.packets = tuple(self.packets), []
        return packets

    def prepare(self, fault=None):
        assert not self.poisoned and self.pending is None and fault is None
        current = self.index.snapshot()
        self.pending = snapshot(self.suite, self.raw.manager, self.rows.manager, self.events, current.pin)
        self.roots[self.pending.identity()] = current
        return self.pending

    def accept(self, cp, certification, fault=None):
        assert not self.poisoned and cp == self.pending and fault is None
        certification.require(cp)
        self.accepted[cp.identity()] = cp
        self.pending = None

    def original(self, cp):
        assert self.accepted[cp.identity()] == cp

    def selected(self, cp):
        self.original(cp)
        return cp

    def key_at(self, cp, key):
        self.original(cp)
        slot, pred, _ = History(self.keys.roots).find(cp.events, key)
        slot = slot if slot is not None else (0 if pred is None else pred)
        proof = fifo.prove_batch(self.roots[cp.identity()], (slot,))
        ordinal, = fifo.verify_batch(cp.index, (slot,), proof)
        assert ordinal is not None
        return self.row(ordinal), dict(slot=slot, index=proof, row=self.row_proof(cp, ordinal))

    def detach(self):
        self.index.detach()
        self.blocks.detach()
        self.index = self.current = self.locator = self.bindings = None
        self.keys.root = None
        for store in (self.raw, self.rows):
            store.manager.peaks = store.manager.regions = store.manager.pairs = None


class Auditor(semantic.Auditor):
    def __init__(self, suite, mapper, cut):
        self.suite, self.mapper = suite, mapper
        self.index, self.blocks = index.Verifier(suite.fifo, cut), blocks.Auditor(suite.block)
        self.raw, self.rows = Manager(suite.raw, False, suite.limit), Manager(suite.rows, False, suite.limit)
        self.events, self.pending, self.poisoned, self.stats = 0, None, False, Counter()
        payload = raw.canonical(raw.sentinel(suite.source_ctx))
        genesis = index.Writer(suite.fifo, cut).append_proven(0)
        assert self.index.advance(0, genesis)
        self.rows.append_leaf(suite.rows.leaf(payload))
        self.blocks.append_own_row(payload)

    def old_row(self, proof):
        assert type(proof) is Old
        assert type(proof.slot) is int and 0 <= proof.slot < self.index.pin.slots
        assert type(proof.ordinal) is int and 0 <= proof.ordinal < self.rows.count
        assert self.index.read(proof.slot, proof.index) == proof.ordinal
        payload = self.blocks.read(proof.ordinal, proof.row)
        assert type(payload) is bytes
        row = json.loads(payload)
        assert type(row) is dict and raw.canonical(row) == payload
        assert set(row) == {'context', 'kind', 'slot', 'key', 'next', 'count', 'head', 'last', 'value', 'event'}
        assert row['slot'] == proof.slot and row['context'] == self.suite.source_ctx
        return row

    def advance(self, packet, fail_after=None):
        committed = False
        try:
            assert not self.poisoned and self.pending is not None and type(packet) is Step
            s, pending = self.suite, self.pending
            creating = False
            if pending.repair is not None:
                assert packet.old is None
                row = pending.repair
            else:
                key = pending.keys[pending.cursor]
                previous = self.old_row(packet.old)
                creating = previous['key'] != key
                if creating:
                    assert previous['key'] is None or previous['key'] < key
                    assert previous['next'] is None or key < previous['next']
                    slot, count = self.index.pin.slots, 1
                    head = raw.empty_head(s.source_ctx, key)
                else:
                    slot, count, head = previous['slot'], previous['count']+1, previous['head']
                event = dict(position=self.events, raw_position=self.raw.count,
                             label_ordinal=len(pending.keys)-1 if pending.cursor == 0 else pending.cursor-1,
                             tag=int(pending.cursor != 0), raw_hash=pending.raw_hash.hex())
                value = raw.event_value(s.source_ctx, key, event, s.w)
                row = dict(context=s.source_ctx, kind='event', slot=slot, key=key, next=previous['next'],
                           count=count, head=raw.chain(s.source_ctx, key, count, head, self.events, value, s.w),
                           last=self.events, value=value, event=event)
                if creating:
                    repair = dict(previous, kind='repair', next=key)
            assert self.rows.count+1+int(creating) <= s.limit
            assert self.rows.count == self.index.pin.rows == self.blocks.count
            payload = raw.canonical(row)
            try:
                advanced = self.index.advance(row['slot'], packet.update, fail_after=fail_after)
            except Exception:
                # An unexpected exception is not a validated rejection. The
                # callee may already have installed some or all new state.
                self.poisoned = True
                raise
            assert advanced
            committed = True
            self.rows.append_leaf(s.rows.leaf(payload))
            self.blocks.append_own_row(payload)
            self.stats['accepted_rows'] += 1
            self.stats['canonical_row_bytes'] += len(payload)
            if creating:
                self.pending = replace(pending, repair=repair)
                self.stats['new_key_phases'] += 1
            else:
                self.events += 1
                self.pending = replace(pending, cursor=pending.cursor+1, repair=None)
                if pending.repair is not None:
                    self.stats['forced_repairs'] += 1
                if self.pending.cursor == len(pending.keys):
                    self.raw.append_leaf(pending.raw_hash)
                    self.pending = None
                    self.stats['completed_raw_records'] += 1
                assert self.rows.count == self.events+self.index.pin.slots
            return True
        except Exception:
            if committed:
                self.poisoned = True
            self.stats['rejected_packets'] += 1
            return False

    def checkpoint(self):
        assert not self.poisoned and self.pending is None
        return snapshot(self.suite, self.raw, self.rows, self.events, self.index.pin)

    def accepts(self, cp):
        try:
            return type(cp) is Snapshot and cp == self.checkpoint()
        except (AssertionError, AttributeError, TypeError, ValueError):
            return False


class Reader(raw.Reader):
    def checkpoint(self, cp):
        s = self.suite
        assert type(cp) is Snapshot and cp.context == s.ctx and cp.index.profile == s.fifo
        fifo.checked_requests(cp.index, ())
        assert all(type(x) is int for x in (cp.raw_count, cp.events))
        assert 0 <= cp.raw_count <= cp.events < s.limit
        assert 1 <= cp.slots <= cp.rows <= s.limit and cp.rows == cp.events+cp.slots
        assert all(type(x) is bytes and len(x) == 32 for x in (cp.raw_root, cp.row_root))
        if cp.raw_count == 0:
            assert cp.events == 0 and cp.slots == cp.rows == 1 and cp.raw_root == s.raw.empty
            assert cp.row_root == s.rows.leaf(raw.canonical(raw.sentinel(s.source_ctx)))
        else:
            assert cp.slots >= 2
        assert self.certification is not None
        self.certification.require(cp)

    def key(self, cp, key, proof):
        assert type(key) is int and 0 <= key < 1 << 256 and key != raw.MARKER
        assert set(proof) == {'slot', 'index', 'row'}
        assert type(proof['slot']) is int and 0 <= proof['slot'] < cp.slots
        ordinal, = fifo.verify_batch(cp.index, (proof['slot'],), proof['index'])
        assert ordinal is not None and proof['row']['index'] == ordinal
        row = self.row(cp, proof['row'])
        assert row['slot'] == proof['slot']
        if row['key'] == key:
            return row
        assert row['key'] is None or row['key'] < key
        assert row['next'] is None or key < row['next']
        return self.zero(key)
