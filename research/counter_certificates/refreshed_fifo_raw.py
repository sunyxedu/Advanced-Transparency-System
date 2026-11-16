"""Own-source ordinal FIFO with bounded current-value copy rounds.

Private shard roots authenticate digest-only refresh. The public joint source
checkpoint authenticates copy rounds; no private roots are exported. Typed
diagnostic, not signatures, durable transactions, or a performance result.
"""

from collections import Counter
from dataclasses import dataclass, field
from hashlib import sha256, shake_256
import json

import cached_fifo_raw as ordinary
import check_selective_raw as raw
import current_row_shards as shards
import current_value_refresh as copies
import fifo_buffer_archive as fifo
import sharded_fifo_raw as source
from check_known_gap_history import History


@dataclass(frozen=True)
class SharedProfile(shards.Profile):
    value_context: bytes = field(init=False, repr=False)

    def __post_init__(self):
        super().__post_init__()
        object.__setattr__(self, 'value_context', sha256(b'ats/shared-current-row-value/v1\0'+
            self.source+bytes((self.bits, self.digest_bytes))).digest())

    def leaf(self, slot, ordinal, payload, work=None):
        assert type(payload) is bytes
        body = self.value_context+b'V'+self.uint(slot)+self.uint(ordinal)+len(payload).to_bytes(8, 'big')+payload
        if work is not None:
            work['hash_calls'] += 1
            work['hash_input_bytes'] += len(body)
        return shake_256(body).digest(self.digest_bytes)


class Suite(source.Suite):
    def __init__(self, original, profile, cut):
        super().__init__(original, profile, cut)
        self.ctx = sha256(b'ats/refreshed-fifo-source/v1\0'+raw.hash_bytes(self.ctx)).hexdigest()
        self.shards = SharedProfile(raw.hash_bytes(self.ctx), cut, original.w, profile.digest_bytes)
        self.copies = copies.Profile(raw.hash_bytes(self.ctx), original.w, profile.digest_bytes)


@dataclass(frozen=True)
class Snapshot(ordinary.Snapshot):
    copies: copies.Snapshot

    def identity(self, unused_profile=None):
        body = b'ats/refreshed-source-checkpoint/v1\0'+super().identity()+self.copies.profile
        body += b''.join(x.to_bytes(8, 'big') for x in (self.copies.rows, self.copies.slots))
        for part in (self.copies.current, self.copies.previous):
            body += b'\0' if part is None else b'\1'+b''.join(x.to_bytes(8, 'big') for x in
                (part.start, part.capacity, part.used))+part.root
        return sha256(body).digest()


def snapshot(suite, raw_manager, rows, events, pin, copy_pin):
    base = ordinary.snapshot(suite, raw_manager, rows, events, pin)
    copies.checked(suite.copies, copy_pin)
    assert (copy_pin.rows, copy_pin.slots) == (pin.rows, pin.slots)
    return Snapshot(base.context, base.raw_count, base.events, base.raw_root, base.row_root, pin, copy_pin)


@dataclass(frozen=True)
class Step:
    source: source.Step
    refresh: shards.Path


@dataclass(frozen=True)
class Latest:
    key: object
    record: object


class Producer(source.Producer):
    def __init__(self, suite, mapper):
        self.copies = copies.Provider(suite.copies)
        super().__init__(suite, mapper)

    def assign(self, row):
        path = None
        if row['kind'] != 'genesis':
            slot = copies.scheduled_slot(self.suite.copies, self.copies.pin)
            path, _ = self.helper.path(slot)
        super().assign(row)
        own, _ = self.helper.path(row['slot'])
        self.copies.append(row['slot'], own.old, own.old if path is None else path.old)
        if row['kind'] != 'genesis':
            self.packets[-1] = Step(self.packets[-1], path)

    def prepare(self, fault=None):
        assert not self.poisoned and self.pending is None and fault is None
        current = self.index.snapshot()
        self.pending = snapshot(self.suite, self.raw.manager, self.rows.manager, self.events,
                                current.pin, self.copies.pin)
        self.roots[self.pending.identity()] = current
        return self.pending

    def key_at(self, cp, key):
        self.original(cp)
        slot, pred, _ = History(self.keys.roots).find(cp.events, key)
        slot = slot if slot is not None else (0 if pred is None else pred)
        index = fifo.prove_batch(self.roots[cp.identity()], (slot,))
        ordinal, = fifo.verify_batch(cp.index, (slot,), index)
        assert ordinal is not None
        payload = self.rows.items[ordinal]
        proof = self.copies.prove(cp.copies, slot, ordinal)
        return json.loads(payload), dict(slot=slot, index=index,
            row=dict(ordinal=ordinal, payload=payload, copy=proof))

    def latest(self, cp, key):
        row, proof = self.key_at(cp, key)
        return Latest(proof, self.record(row) if row['key'] == key else None)

    def detach(self):
        self.copies.detach()
        super().detach()


class CapturedHelper(shards.Auditor):
    captured = None

    def prepare(self, slot, payload, path):
        plan = super().prepare(slot, payload, path)
        self.captured = plan.rows, plan.slot, plan.leaf
        return plan


class Auditor(source.Auditor):
    def __init__(self, suite, mapper):
        super().__init__(suite, mapper)
        helper = CapturedHelper(suite.shards)
        helper.rows, helper.slots, helper.roots, helper.work = (
            self.helper.rows, self.helper.slots, self.helper.roots, self.helper.work)
        self.helper = helper
        self.copies, self.refresh_work = copies.Auditor(suite.copies), Counter()
        genesis = suite.shards.leaf(0, 0, raw.canonical(raw.sentinel(suite.source_ctx)))
        self.copies.append(0, genesis, genesis)

    def advance(self, packet, fault=None, fail_after_copy=False):
        committed = False
        self.helper.captured = None
        try:
            assert not self.poisoned and self.pending is not None and type(packet) is Step
            p, path = self.suite.shards, packet.refresh
            assert (self.copies.pin.rows, self.copies.pin.slots) == (self.rows.count, self.index.pin.slots)
            target = copies.scheduled_slot(self.suite.copies, self.copies.pin)
            assert type(path) is shards.Path and path.profile == p.context
            assert type(path.slot) is int and path.slot == target < self.helper.slots
            assert shards.fold(p, target, path.old, path.siblings, self.refresh_work) == self.helper.root(target >> p.cut)
            self.refresh_work['authenticated_digest_refreshes'] += 1
            self.refresh_work['refresh_digest_bytes'] += len(path.old)
            old_rows = self.rows.count
            if not super().advance(packet.source, fault=fault):
                return False
            committed = True
            ordinal, slot, value = self.helper.captured
            assert ordinal == old_rows and slot == packet.source.helper.slot
            self.copies.append(slot, value, path.old)
            if fail_after_copy:
                raise RuntimeError('injected local copy-log failure after source commit')
            assert self.copies.pin.rows == self.rows.count
            return True
        except Exception:
            if committed:
                self.poisoned = True
            self.refresh_work['rejected_attempts'] += 1
            return False
        finally:
            self.helper.captured = None

    def checkpoint(self):
        assert not self.poisoned and self.pending is None
        return snapshot(self.suite, self.raw, self.rows, self.events, self.index.pin, self.copies.pin)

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
        assert all(type(x) is bytes and len(x) == 32 for x in (cp.raw_root, cp.row_root))
        copies.checked(s.copies, cp.copies)
        assert (cp.copies.rows, cp.copies.slots) == (cp.rows, cp.slots)
        if cp.raw_count == 0:
            assert cp.events == 0 and cp.slots == cp.rows == 1 and cp.raw_root == s.raw.empty
            assert cp.row_root == s.rows.leaf(raw.canonical(raw.sentinel(s.source_ctx)))
        else:
            assert cp.slots >= 2
        assert self.certification is not None
        self.certification.require(cp)

    def key(self, cp, key, proof):
        assert type(key) is int and 0 <= key < 1 << 256 and key != raw.MARKER
        assert type(proof) is dict and set(proof) == {'slot', 'index', 'row'}
        slot, body = proof['slot'], proof['row']
        assert type(slot) is int and 0 <= slot < cp.slots
        assert type(body) is dict and set(body) == {'ordinal', 'payload', 'copy'}
        ordinal, = fifo.verify_batch(cp.index, (slot,), proof['index'])
        assert type(body['ordinal']) is int and body['ordinal'] == ordinal and 0 <= ordinal < cp.rows
        digest = self.suite.shards.leaf(slot, ordinal, body['payload'])
        assert copies.verify(self.suite.copies, cp.copies, slot, ordinal, digest, body['copy'])
        row = json.loads(body['payload'])
        assert type(row) is dict and raw.canonical(row) == body['payload']
        assert set(row) == {'context', 'kind', 'slot', 'key', 'next', 'count', 'head', 'last', 'value', 'event'}
        assert row['context'] == self.suite.source_ctx and type(row['slot']) is int and row['slot'] == slot
        # Correct source certification establishes the remaining row invariant.
        if row['key'] == key:
            return row
        assert row['key'] is None or type(row['key']) is int and row['key'] < key
        assert row['next'] is None or type(row['next']) is int and key < row['next']
        return self.zero(key)

    @raw.reject_errors
    def head(self, cp, key, proof):
        self.checkpoint(cp)
        return self.key(cp, key, proof)

    @raw.reject_errors
    def latest(self, cp, key, proof):
        self.checkpoint(cp)
        assert type(proof) is Latest
        row = self.key(cp, key, proof.key)
        if not row['count']:
            assert proof.record is None
            return False, None
        event, value = self.record(cp, key, proof.record)
        assert event == row['event'] and value == row['value']
        return True, proof.record
