"""Own-byte raw audit using cached exact radix reads and assignments.

Diagnostic only. Original physical roots are retained directly. The existing
attestation registry is a trust premise, not signatures or durable consensus.
Unexpected local failures after a validated index commit poison the role;
this is not a filesystem crash-recovery protocol or a benchmark.
"""

from collections import Counter
from dataclasses import dataclass, replace
from hashlib import sha256
import json

import cached_selector_radix as radix
import check_selective_raw as raw
from check_known_gap_history import History, KnownGapMap
from linear_belt import Manager, Store
from word_trie_locator import WordTrie


class Suite:
    def __init__(self, source, degree):
        assert source.w <= 56
        self.original = source
        self.radix = radix.Config(raw.hash_bytes(source.source_ctx), degree, source.w)
        self.ctx = sha256(b'ats-cached-raw-audit/v1\0'+
                          raw.hash_bytes(source.source_ctx)+self.radix.local.context).hexdigest()

    def __getattr__(self, name):
        return getattr(self.original, name)


def binding(suite, ordinal, payload):
    assert type(ordinal) is int and 0 <= ordinal < suite.limit
    assert type(payload) is bytes
    return sha256(b'ats-cached-canonical-row/v1\0'+raw.hash_bytes(suite.ctx)+
                  ordinal.to_bytes(8, 'big')+payload).digest()


@dataclass(frozen=True)
class Snapshot:
    context: str
    raw_count: int
    events: int
    raw_root: bytes
    row_root: bytes
    index: radix.Snapshot

    @property
    def rows(self):
        return self.index.writes

    @property
    def slots(self):
        return self.index.length

    def identity(self, unused_profile=None):
        return sha256(b'ats-cached-raw-checkpoint/v1\0'+raw.hash_bytes(self.context)+
                      radix.local.uints(self.raw_count, self.events, self.rows,
                                        self.slots, self.index.height)+
                      self.raw_root+self.row_root+self.index.root).digest()


def snapshot(suite, raw_manager, rows, events, index):
    assert rows.count == index.writes == events+index.length
    return Snapshot(suite.ctx, raw_manager.count, events, raw_manager.root, rows.root, index)


@dataclass(frozen=True)
class RowOpening:
    ordinal: int
    payload: bytes
    path: radix.Read


@dataclass(frozen=True)
class Step:
    old: object
    update: radix.Update


class Producer(raw.Producer):
    """Reuse the source semantics, with a different index and proof archive."""
    def __init__(self, suite, mapper, cut):
        self.suite, self.mapper, self.cut = suite, mapper, cut
        self.raw, self.rows = Store(suite.raw, suite.limit), Store(suite.rows, suite.limit)
        self.current, self.postings = [raw.sentinel(suite.source_ctx)], [[]]
        self.locator = WordTrie(256, 379, suite.w)
        self.keys = KnownGapMap(256, suite.w)
        self.events, self.poisoned, self.pending, self.retention = 0, False, None, None
        self.accepted = {}
        self.index = radix.Writer(suite.radix)
        self.archive = self.index.archive
        self.bindings, self.binding_ordinals, self.packets = [], {}, []
        self.assign(self.current[0])

    def assign(self, row):
        old = None
        if row['kind'] == 'event':
            if row['slot'] < self.index.state.length:
                selected = row['slot']
            else:
                found = self.locator.locate(row['key'])
                selected = 0 if found.pred is None else found.pred.value.slot
            ordinal, payload = self.bindings[selected]
            old = RowOpening(ordinal, payload, self.index.read_current(selected, self.cut))
        ordinal, payload = self.rows.count, raw.canonical(row)
        leaf = binding(self.suite, ordinal, payload)
        assert leaf not in self.binding_ordinals
        self.rows.append(payload)
        packet = self.index.assign(row['slot'], leaf, self.cut)
        if row['slot'] == len(self.bindings):
            self.bindings.append((ordinal, payload))
        else:
            self.bindings[row['slot']] = ordinal, payload
        self.binding_ordinals[leaf] = ordinal
        if row['kind'] != 'genesis':
            self.packets.append(Step(old, packet))

    def take_packets(self):
        packets, self.packets = tuple(self.packets), []
        return packets

    def prepare(self, fault=None):
        assert not self.poisoned and self.pending is None and fault is None
        self.pending = snapshot(self.suite, self.raw.manager, self.rows.manager,
                                self.events, self.index.state)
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
        proof = self.archive.prove(cp.index, slot)
        leaf = radix.verify_read(self.suite.radix, cp.index, slot, proof)
        ordinal = self.binding_ordinals[leaf]
        return self.row(ordinal), dict(slot=slot, index=proof, row=self.row_proof(cp, ordinal))

    def detach(self):
        self.index.detach()
        self.index = self.current = self.locator = self.bindings = None
        self.keys.root = None
        for store in (self.raw, self.rows):
            store.manager.peaks = store.manager.regions = store.manager.pairs = None


@dataclass(frozen=True)
class Pending:
    raw_hash: bytes
    keys: tuple
    cursor: int = 0
    repair: object = None


class Auditor:
    def __init__(self, suite, mapper, cut):
        self.suite, self.mapper = suite, mapper
        self.index = radix.Auditor(suite.radix, cut)
        self.raw = Manager(suite.raw, False, suite.limit)
        self.rows = Manager(suite.rows, False, suite.limit)
        self.events, self.pending, self.poisoned = 0, None, False
        self.stats = Counter()
        payload = raw.canonical(raw.sentinel(suite.source_ctx))
        leaf = binding(suite, 0, payload)
        # The known genesis is constructed locally, not taken from a server.
        genesis = radix.Writer(suite.radix).assign(0, leaf, cut)
        assert self.index.advance(0, leaf, genesis, expected_old=radix.local.ZERO) == radix.local.ZERO
        self.rows.append_leaf(suite.rows.leaf(payload))

    def begin(self, payload):
        assert not self.poisoned and self.pending is None and type(payload) is bytes
        assert self.raw.count < self.suite.limit
        labels = list(self.mapper(payload))
        assert all(type(label) is bytes for label in labels)
        keys = tuple(sorted({raw.key_for(self.suite.config['mapper_id'], label) for label in labels}))
        assert self.events+1+len(keys) < self.suite.limit
        self.pending = Pending(self.suite.raw.leaf(payload), (raw.MARKER,)+keys)
        self.stats['own_input_bytes'] += len(payload)
        self.stats['own_normalized_labels'] += len(keys)

    def old_row(self, opening):
        assert type(opening) is RowOpening
        assert type(opening.ordinal) is int and 0 <= opening.ordinal < self.rows.count
        assert type(opening.payload) is bytes
        row = json.loads(opening.payload)
        assert type(row) is dict and raw.canonical(row) == opening.payload
        assert set(row) == {'context', 'kind', 'slot', 'key', 'next', 'count', 'head', 'last', 'value', 'event'}
        assert row['context'] == self.suite.source_ctx
        assert type(row['slot']) is int and 0 <= row['slot'] < self.index.state.length
        leaf = binding(self.suite, opening.ordinal, opening.payload)
        assert self.index.read(row['slot'], opening.path) == leaf
        # Accepted leaves are generated only by this own-source machine, so the
        # authenticated canonical body inherits its schema/semantic invariant.
        return row, leaf

    def advance(self, packet, fail_after=None):
        committed = False
        try:
            assert not self.poisoned and self.pending is not None and type(packet) is Step
            s, pending = self.suite, self.pending
            creating = False
            if pending.repair is not None:
                assert packet.old is None
                row, old_leaf = pending.repair
            else:
                key = pending.keys[pending.cursor]
                previous, authenticated = self.old_row(packet.old)
                creating = previous['key'] != key
                if creating:
                    assert previous['key'] is None or previous['key'] < key
                    assert previous['next'] is None or key < previous['next']
                    slot, count = self.index.state.length, 1
                    head, old_leaf = raw.empty_head(s.source_ctx, key), radix.local.ZERO
                else:
                    slot, count = previous['slot'], previous['count']+1
                    head, old_leaf = previous['head'], authenticated
                event = dict(position=self.events, raw_position=self.raw.count,
                             label_ordinal=len(pending.keys)-1 if pending.cursor == 0 else pending.cursor-1,
                             tag=int(pending.cursor != 0), raw_hash=pending.raw_hash.hex())
                value = raw.event_value(s.source_ctx, key, event, s.w)
                row = dict(context=s.source_ctx, kind='event', slot=slot, key=key, next=previous['next'],
                           count=count, head=raw.chain(s.source_ctx, key, count, head, self.events, value, s.w),
                           last=self.events, value=value, event=event)
                if creating:
                    repair = dict(previous, kind='repair', next=key), authenticated
            assert self.rows.count+1+int(creating) <= s.limit
            payload = raw.canonical(row)
            leaf = binding(s, self.rows.count, payload)
            result = self.index.advance(row['slot'], leaf, packet.update,
                                        expected_old=old_leaf, fail_after=fail_after)
            assert result == old_leaf
            committed = True
            self.rows.append_leaf(s.rows.leaf(payload))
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
                assert self.rows.count == self.events+self.index.state.length
            return True
        except (AssertionError, AttributeError, IndexError, KeyError, TypeError,
                ValueError, OverflowError):
            if committed:
                self.poisoned = True
            self.stats['rejected_packets'] += 1
            return False

    def checkpoint(self):
        assert not self.poisoned and self.pending is None
        return snapshot(self.suite, self.raw, self.rows, self.events, self.index.state)

    def accepts(self, cp):
        try:
            return type(cp) is Snapshot and cp == self.checkpoint()
        except (AssertionError, AttributeError, TypeError, ValueError):
            return False


class Reader(raw.Reader):
    def checkpoint(self, cp):
        s = self.suite
        assert type(cp) is Snapshot and cp.context == s.ctx
        radix.valid_snapshot(s.radix, cp.index)
        assert all(type(x) is int for x in (cp.raw_count, cp.events))
        assert 0 <= cp.raw_count <= cp.events < s.limit
        assert 1 <= cp.slots <= cp.rows <= s.limit and cp.rows == cp.events+cp.slots
        assert radix.local.hash_value(cp.raw_root) and radix.local.hash_value(cp.row_root)
        if cp.raw_count == 0:
            assert cp.events == 0 and cp.slots == cp.rows == 1
            assert cp.raw_root == s.raw.empty
            assert cp.row_root == s.rows.leaf(raw.canonical(raw.sentinel(s.source_ctx)))
        else:
            assert cp.slots >= 2
        assert self.certification is not None
        self.certification.require(cp)

    def key(self, cp, key, proof):
        assert type(key) is int and 0 <= key < 1 << 256 and key != raw.MARKER
        assert set(proof) == {'slot', 'index', 'row'}
        leaf = radix.verify_read(self.suite.radix, cp.index, proof['slot'], proof['index'])
        assert leaf is not None
        row = self.row(cp, proof['row'])
        assert row['slot'] == proof['slot']
        assert binding(self.suite, proof['row']['index'], proof['row']['payload']) == leaf
        if row['key'] == key:
            return row
        assert row['key'] is None or row['key'] < key
        assert row['next'] is None or key < row['next']
        return self.zero(key)
