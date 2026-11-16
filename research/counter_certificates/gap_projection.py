"""Presence-only source projection for ordinary historical FIFO queries.

Each first key creates a gap and repairs its predecessor; repeated values do
not change this index. The jointly certified source premise is unchanged.
Diagnostic only: typed packets, no signatures or durable recovery protocol.
"""

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
import json

import cached_fifo_raw as ordinary
import check_selective_raw as raw
import fifo_buffer_archive as fifo
import fifo_transition as transition
import sharded_fifo_raw as source
from check_known_gap_history import History
from linear_belt import Domains, Manager, Store, verify_inclusion


class Suite(source.Suite):
    def __init__(self, original, profile, cut):
        super().__init__(original, profile, cut)
        self.ctx = sha256(b'ats-gap-projection/v1\0'+raw.hash_bytes(self.ctx)).hexdigest()
        self.gaps = Domains(self.ctx, 'presence-gap')


def gap(suite, slot, key, successor):
    return raw.canonical(dict(context=suite.ctx, slot=slot, key=key, next=successor))


@dataclass(frozen=True)
class Snapshot(ordinary.Snapshot):
    gap_root: bytes
    gap_index: fifo.Pin

    def identity(self, unused_profile=None):
        pin = self.gap_index
        return sha256(b'ats-gap-source-checkpoint/v1\0'+super().identity()+
                      pin.profile.context+b''.join(x.to_bytes(8, 'big') for x in
                      (pin.rows, pin.slots, pin.height))+self.gap_root+pin.root).digest()


def snapshot(suite, raw_manager, rows, events, pin, gaps, gap_pin):
    base = ordinary.snapshot(suite, raw_manager, rows, events, pin)
    assert gaps.count == gap_pin.rows == 2*pin.slots-1 and gap_pin.slots == pin.slots
    return Snapshot(base.context, base.raw_count, base.events, base.raw_root,
                    base.row_root, pin, gaps.root, gap_pin)


@dataclass(frozen=True)
class Step:
    source: source.Step
    gap: object


@dataclass(frozen=True)
class Absence:
    slot: int
    index: object
    ordinal: int
    payload: bytes
    siblings: tuple


@dataclass(frozen=True)
class Latest:
    kind: str
    proof: object


class Producer(source.Producer):
    def __init__(self, suite, mapper):
        self.gaps, self.gap_index = Store(suite.gaps, suite.limit), transition.Writer(suite.fifo)
        self.gap_roots = {}
        super().__init__(suite, mapper)

    def assign(self, row):
        projected = row['kind'] in ('genesis', 'repair') or row['slot'] == self.gap_index.slots
        super().assign(row)
        update = None
        if projected:
            self.gaps.append(gap(self.suite, row['slot'], row['key'], row['next']))
            update = self.gap_index.append_proven(row['slot'])
        if row['kind'] != 'genesis':
            self.packets[-1] = Step(self.packets[-1], update)

    def prepare(self, fault=None):
        assert not self.poisoned and self.pending is None and fault is None
        base, projected = self.index.snapshot(), self.gap_index.snapshot()
        self.pending = snapshot(self.suite, self.raw.manager, self.rows.manager, self.events,
                                base.pin, self.gaps.manager, projected.pin)
        identity = self.pending.identity()
        self.roots[identity], self.gap_roots[identity] = base, projected
        return self.pending

    def absence(self, cp, key):
        self.original(cp)
        assert type(key) is int and 0 <= key < 1 << 256 and key != raw.MARKER
        slot, pred, _ = History(self.keys.roots).find(cp.events, key)
        assert slot is None
        slot = 0 if pred is None else pred
        path = fifo.prove_batch(self.gap_roots[cp.identity()], (slot,))
        ordinal, = fifo.verify_batch(cp.gap_index, (slot,), path)
        assert ordinal is not None
        return Absence(slot, path, ordinal, self.gaps.items[ordinal],
                       tuple(self.gaps.inclusion(ordinal, cp.gap_index.rows)))

    def latest(self, cp, key):
        self.original(cp)
        slot, _, _ = History(self.keys.roots).find(cp.events, key)
        if slot is None:
            return Latest('absent', self.absence(cp, key))
        return Latest('row', super().latest(cp, key))

    def detach(self):
        self.gap_index.detach()
        self.gap_index = None
        super().detach()
        self.gaps.manager.peaks = self.gaps.manager.regions = self.gaps.manager.pairs = None


class Auditor(source.Auditor):
    def __init__(self, suite, mapper):
        super().__init__(suite, mapper)
        self.gaps = Manager(suite.gaps, False, suite.limit)
        self.gap_index, self.gap_stats = transition.Verifier(suite.fifo), Counter()
        genesis = transition.Writer(suite.fifo).append_proven(0)
        assert self.gap_index.advance(0, genesis)
        self.gaps.append_leaf(suite.gaps.leaf(gap(suite, 0, None, None)))

    def advance(self, packet, fault=None, fail_after_projection=False):
        source_committed, work = False, Counter()
        try:
            assert not self.poisoned and self.pending is not None and type(packet) is Step
            expected = None
            if self.pending.repair is not None:
                row = self.pending.repair
                expected = row['slot'], row['key'], row['next']
            else:
                key = self.pending.keys[self.pending.cursor]
                previous = self.old_row(packet.source.old)
                if previous['key'] != key:
                    expected = self.index.pin.slots, key, previous['next']
            result = payload = None
            if expected is None:
                assert packet.gap is None
            else:
                slot, key, successor = expected
                payload = gap(self.suite, slot, key, successor)
                assert self.gaps.count == self.gap_index.pin.rows < self.suite.limit
                assert type(packet.gap) is transition.Update and packet.gap.before == self.gap_index.pin
                result = transition.compute(self.gap_index.pin, slot, packet.gap.frames, work)
                assert result == packet.gap.after
            # Gap proof work is complete before any source mutation.
            if not super().advance(packet.source, fault=fault):
                return False
            source_committed = True
            if expected is not None:
                self.gaps.append_leaf(self.suite.gaps.leaf(payload))
                self.gap_index.pin, self.gap_index.accepted = result, self.gap_index.accepted+1
                self.gap_stats['accepted_projection_rows'] += 1
                self.gap_stats['projection_payload_bytes'] += len(payload)
                if fail_after_projection:
                    raise RuntimeError('injected post-source projection failure')
            else:
                self.gap_stats['unchanged_projection_phases'] += 1
            if self.pending is None:
                assert self.gaps.count == self.gap_index.pin.rows == 2*self.index.pin.slots-1
                assert self.gap_index.pin.slots == self.index.pin.slots
            return True
        except Exception:
            if source_committed:
                self.poisoned = True
            self.gap_stats['rejected_packets'] += 1
            return False
        finally:
            self.gap_index.work.update(work)

    def checkpoint(self):
        assert not self.poisoned and self.pending is None
        return snapshot(self.suite, self.raw, self.rows, self.events, self.index.pin,
                        self.gaps, self.gap_index.pin)

    def accepts(self, cp):
        try:
            return type(cp) is Snapshot and cp == self.checkpoint()
        except (AssertionError, AttributeError, TypeError, ValueError):
            return False


class Reader(source.Reader):
    def checkpoint(self, cp):
        s = self.suite
        assert type(cp) is Snapshot and cp.context == s.ctx and cp.index.profile == s.fifo
        fifo.checked_requests(cp.index, ())
        assert all(type(x) is int for x in (cp.raw_count, cp.events))
        assert 0 <= cp.raw_count <= cp.events < s.limit
        assert 1 <= cp.slots <= cp.rows <= s.limit and cp.rows == cp.events+cp.slots
        assert all(type(x) is bytes and len(x) == 32 for x in (cp.raw_root, cp.row_root, cp.gap_root))
        assert cp.gap_index.profile == s.fifo
        fifo.checked_requests(cp.gap_index, ())
        assert cp.gap_index.slots == cp.slots and cp.gap_index.rows == 2*cp.slots-1 <= cp.rows
        if cp.raw_count == 0:
            assert cp.events == 0 and cp.slots == cp.rows == 1 and cp.raw_root == s.raw.empty
            assert cp.row_root == s.rows.leaf(raw.canonical(raw.sentinel(s.source_ctx)))
            assert cp.gap_root == s.gaps.leaf(gap(s, 0, None, None))
        else:
            assert cp.slots >= 2
        assert self.certification is not None
        self.certification.require(cp)

    @raw.reject_errors
    def absence(self, cp, key, proof):
        self.checkpoint(cp)
        assert type(key) is int and 0 <= key < 1 << 256 and key != raw.MARKER
        assert type(proof) is Absence and type(proof.slot) is int and 0 <= proof.slot < cp.slots
        assert type(proof.ordinal) is int and 0 <= proof.ordinal < cp.gap_index.rows
        assert type(proof.siblings) is tuple
        ordinal, = fifo.verify_batch(cp.gap_index, (proof.slot,), proof.index)
        assert ordinal == proof.ordinal
        verify_inclusion(self.suite.gaps, proof.payload, ordinal, cp.gap_index.rows,
                         cp.gap_root, proof.siblings)
        row = json.loads(proof.payload)
        assert type(row) is dict and raw.canonical(row) == proof.payload
        assert set(row) == {'context', 'slot', 'key', 'next'} and row['context'] == self.suite.ctx
        assert type(row['slot']) is int and row['slot'] == proof.slot
        previous, successor = row['key'], row['next']
        assert previous is None and proof.slot == 0 or type(previous) is int and 0 <= previous < key
        assert successor is None or type(successor) is int and key < successor < 1 << 256
        return True

    @raw.reject_errors
    def latest(self, cp, key, proof):
        assert type(proof) is Latest and type(proof.kind) is str
        if proof.kind == 'absent':
            assert self.absence(cp, key, proof.proof) is True
            return False, None
        assert proof.kind == 'row'
        answer = super().latest(cp, key, proof.proof)
        assert answer is not None
        return answer
