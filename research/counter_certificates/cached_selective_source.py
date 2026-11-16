"""Own-source phases and bounded body refresh over the cached selective index.

Typed relation diagnostic. Wide index/helper values coexist with the existing
32-byte source/copy commitments; this is not a uniform security instantiation,
native predecessor implementation, signature protocol or performance result.
"""

from collections import Counter
from dataclasses import dataclass, replace
from hashlib import sha256
import json

import cached_fifo_raw as ordinary
import cached_selective_index as index
import check_selective_raw as raw
import current_row_shards as shards
import current_value_refresh as copies
import refreshed_fifo_raw as refreshed
import sharded_fifo_raw as source
from check_known_gap_history import History, KnownGapMap
from linear_belt import Manager, Store
from word_trie_locator import WordTrie


class SharedProfile(refreshed.SharedProfile):
    """Wide helper values; the private cutoff does not enter the value hash."""

    def __post_init__(self):
        assert type(self.source) is bytes and len(self.source) == 32
        assert type(self.bits) is int and 8 <= self.bits <= 56
        assert type(self.cut) is int and 0 <= self.cut <= self.bits
        assert type(self.digest_bytes) is int and 16 <= self.digest_bytes <= 1 << 20
        shape = bytes((self.bits,))+self.digest_bytes.to_bytes(8, 'big')
        object.__setattr__(self, 'context', sha256(b'ats/wide-private-row/v1\0'+
            self.source+shape+bytes((self.cut,))).digest())
        object.__setattr__(self, 'value_context', sha256(b'ats/wide-current-row-value/v1\0'+
            self.source+shape).digest())
        defaults = [self.hash(b'Z')]
        for level in range(1, self.cut+1):
            defaults.append(self.branch(level, defaults[-1], defaults[-1]))
        object.__setattr__(self, 'empty', tuple(defaults))


class CopyProfile(copies.Profile):
    """Wide recorded values; inherited copy-tree roots remain 32 bytes."""

    def __post_init__(self):
        assert type(self.source) is bytes and len(self.source) == 32
        assert type(self.bits) is int and 8 <= self.bits <= 56
        assert type(self.digest_bytes) is int and 16 <= self.digest_bytes <= 1 << 20
        object.__setattr__(self, 'context', sha256(b'ats/wide-value-copy-rounds/v1\0'+
            self.source+bytes((self.bits,))+self.digest_bytes.to_bytes(8, 'big')).digest())


class Suite(ordinary.Suite):
    index_backend, profile_type = index, index.Profile
    context_domain = b'ats/cached-selective-source/v1\0'

    def __init__(self, original, profile, cut):
        assert type(profile) is self.profile_type and original.w <= 56
        assert 2*original.limit <= profile.counter_limit
        assert original.limit <= profile.spans[-1]
        # Charge headers from every visited level, new nodes and the index's
        # preflight margin; admitting an ordinal alone is insufficient.
        assert (2*len(profile.spans)+16)*(original.limit+2) < profile.counter_limit
        self.original, self.p = original, profile
        self.ctx = sha256(self.context_domain+
            raw.hash_bytes(original.source_ctx)+profile.identity).hexdigest()
        self.shards = SharedProfile(raw.hash_bytes(self.ctx), cut, original.w, profile.digest_bytes)
        self.copies = CopyProfile(raw.hash_bytes(self.ctx), original.w, profile.digest_bytes)


@dataclass(frozen=True)
class Snapshot(refreshed.Snapshot):
    def identity(self, unused_profile=None):
        def blob(value):
            return len(value).to_bytes(8, 'big')+value

        counts = (self.raw_count, self.events, self.rows, self.slots, self.index.height,
                  self.index.root.owner, self.index.root.hid)
        body = b'ats/cached-selective-source-checkpoint/v1\0'+raw.hash_bytes(self.context)
        body += b''.join(x.to_bytes(8, 'big') for x in counts)
        body += b''.join(blob(x) for x in (self.raw_root, self.row_root,
                                          self.index.profile, self.index.root.root))
        body += self.copies.profile+b''.join(x.to_bytes(8, 'big') for x in
                                           (self.copies.rows, self.copies.slots))
        for part in (self.copies.current, self.copies.previous):
            body += b'\0' if part is None else b'\1'+b''.join(x.to_bytes(8, 'big') for x in
                (part.start, part.capacity, part.used))+blob(part.root)
        return sha256(body).digest()


def snapshot(suite, raw_manager, rows, events, pin, copy_pin):
    index.checked_pin(suite.p, pin)
    copies.checked(suite.copies, copy_pin)
    assert rows.count == pin.rows == events+pin.slots
    assert (copy_pin.rows, copy_pin.slots) == (pin.rows, pin.slots)
    return Snapshot(suite.ctx, raw_manager.count, events, raw_manager.root, rows.root, pin, copy_pin)


class Producer(refreshed.Producer):
    def __init__(self, suite, mapper):
        self.suite, self.mapper = suite, mapper
        self.raw, self.rows = Store(suite.raw, suite.limit), Store(suite.rows, suite.limit)
        self.current, self.postings = [raw.sentinel(suite.source_ctx)], [[]]
        self.locator, self.keys = WordTrie(256, 379, suite.w), KnownGapMap(256, suite.w)
        self.events, self.poisoned, self.pending, self.retention = 0, False, None, None
        self.accepted, self.roots, self.bindings, self.packets = {}, {}, [], []
        self.index, self.helper = suite.index_backend.Writer(suite.p), self.make_helper(suite)
        self.archive = suite.index_backend.Archive(suite.p, self.index.objects, self.index.block_versions)
        self.copies = copies.Provider(suite.copies)
        self.assign(self.current[0])

    def make_helper(self, suite):
        return shards.Provider(suite.shards)

    def index_update(self, slot):
        return self.index.append(slot)

    def prepare(self, fault=None):
        assert not self.poisoned and self.pending is None and fault is None
        self.pending = snapshot(self.suite, self.raw.manager, self.rows.manager, self.events,
                                self.index.snapshot(), self.copies.pin)
        return self.pending

    def key_at(self, cp, key):
        self.original(cp)
        slot, pred, _ = History(self.keys.roots).find(cp.events, key)
        slot = slot if slot is not None else (0 if pred is None else pred)
        proof = self.archive.prove(cp.index, slot)
        ok, ordinal = self.suite.index_backend.verify(self.suite.p, cp.index, slot, proof)
        assert ok and ordinal is not None
        payload = self.rows.items[ordinal]
        return json.loads(payload), dict(slot=slot, index=proof,
            row=dict(ordinal=ordinal, payload=payload, copy=self.copies.prove(cp.copies, slot, ordinal)))

    def detach(self):
        self.archive = self.index.detach()
        self.copies.detach()
        self.helper.roots = None
        self.index = self.helper = self.current = self.locator = self.bindings = None
        self.keys.root = None
        for store in (self.raw, self.rows):
            store.manager.peaks = store.manager.regions = store.manager.pairs = None


class InjectedFailure(RuntimeError):
    pass


class Auditor(source.Auditor):
    def __init__(self, suite, mapper):
        self.suite, self.mapper = suite, mapper
        self.index, self.helper = suite.index_backend.Auditor(suite.p), self.make_helper(suite)
        self.raw, self.rows = Manager(suite.raw, False, suite.limit), Manager(suite.rows, False, suite.limit)
        self.events, self.pending, self.poisoned, self.stats = 0, None, False, Counter()
        self.copies, self.refresh_work = copies.Auditor(suite.copies), Counter()
        payload = raw.canonical(raw.sentinel(suite.source_ctx))
        genesis = suite.index_backend.Writer(suite.p).append(0)
        assert self.index.advance(0, genesis)
        helper_plan = self.initialize_helper(payload)
        self.rows.append_leaf(suite.rows.leaf(payload))
        leaf = suite.shards.leaf(0, 0, payload)
        self.copies.append(0, leaf, leaf)
        self.finish_helper(helper_plan)

    def make_helper(self, suite):
        return shards.Auditor(suite.shards)

    def initialize_helper(self, payload):
        path = shards.Provider(self.suite.shards).assign(0, payload)
        assert self.helper.advance(0, payload, path)

    def finish_helper(self, plan):
        """Private authenticators may issue receipts after the source commit."""

    def refresh_digest(self, path):
        s, p = self.suite, self.suite.shards
        target = copies.scheduled_slot(s.copies, self.copies.pin)
        assert type(path) is shards.Path and path.profile == p.context
        assert type(path.slot) is int and path.slot == target < self.helper.slots
        assert shards.fold(p, target, path.old, path.siblings, self.refresh_work) == self.helper.root(target >> p.cut)
        self.refresh_work['authenticated_digest_refreshes'] += 1
        self.refresh_work['refresh_digest_bytes'] += len(path.old)
        return path.old

    def helper_restored(self, plan, error):
        # Only the documented restored failure is retryable.
        assert isinstance(error, shards.InjectedFailure)
        assert (self.helper.rows, self.helper.slots, self.helper.root(plan.block)) == (
            plan.rows, plan.slots, plan.old)
        assert len(self.helper.roots) == (plan.slots+self.suite.shards.capacity-1)//self.suite.shards.capacity

    def advance(self, packet, fault=None, index_fault=None):
        helper_plan = index_plan = None
        helper_started = helper_done = permanent = False
        try:
            assert fault in (None, 'helper_root', 'after_helper', 'after_index', 'after_copy')
            assert not self.poisoned and self.pending is not None and type(packet) is refreshed.Step
            s, pending, step = self.suite, self.pending, packet.source
            assert type(step) is source.Step
            assert self.rows.count == self.index.pin.rows == self.helper.rows == self.copies.pin.rows
            assert self.index.pin.slots == self.helper.slots == self.copies.pin.slots
            refresh_digest = self.refresh_digest(packet.refresh)
            creating = False
            if pending.repair is not None:
                assert step.old is None
                row = pending.repair
            else:
                key = pending.keys[pending.cursor]
                previous = self.old_row(step.old)
                creating = previous['key'] != key
                if creating:
                    assert previous['key'] is None or previous['key'] < key
                    assert previous['next'] is None or key < previous['next']
                    slot, count, head = self.index.pin.slots, 1, raw.empty_head(s.source_ctx, key)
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
            payload = raw.canonical(row)
            helper_plan = self.helper.prepare(row['slot'], payload, step.helper)
            index_plan = self.index.prepare(row['slot'], step.update, fault=index_fault)
            assert index_plan is not None
            assert (index_plan.after.rows, index_plan.after.slots) == (
                helper_plan.rows+1, helper_plan.slots+int(helper_plan.slot == helper_plan.slots))
            helper_started = True
            self.helper.commit(helper_plan, fail_after_root=fault == 'helper_root')
            helper_done = True
            if fault == 'after_helper':
                raise InjectedFailure('private root installed, index still prepared')
            # The callee may install the pin and then raise. Set this before
            # entering it so that every such failure blocks publication.
            permanent = True
            self.index.commit(index_plan)
            if fault == 'after_index':
                raise InjectedFailure('index committed before source log advancement')
            self.rows.append_leaf(s.rows.leaf(payload))
            self.copies.append(row['slot'], helper_plan.leaf, refresh_digest)
            if fault == 'after_copy':
                raise InjectedFailure('copy and row logs committed before source phase completion')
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
            self.finish_helper(helper_plan)
            return True
        except Exception as error:
            if permanent:
                self.poisoned = True
            else:
                try:
                    if helper_done:
                        self.helper.rollback(helper_plan)
                    elif helper_started:
                        self.helper_restored(helper_plan, error)
                    if index_plan is not None and self.index.pending is index_plan:
                        self.index.abort(index_plan)
                except Exception:
                    self.poisoned = True
            self.stats['rejected_packets'] += 1
            return False

    def checkpoint(self):
        assert not self.poisoned and self.pending is None
        return snapshot(self.suite, self.raw, self.rows, self.events, self.index.snapshot(), self.copies.pin)

    def accepts(self, cp):
        try:
            return type(cp) is Snapshot and cp == self.checkpoint()
        except (AssertionError, AttributeError, TypeError, ValueError):
            return False


class Reader(refreshed.Reader):
    def checkpoint(self, cp):
        s = self.suite
        assert type(cp) is Snapshot and cp.context == s.ctx
        index.checked_pin(s.p, cp.index)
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
        ok, ordinal = self.suite.index_backend.verify(self.suite.p, cp.index, slot, proof['index'])
        assert ok and type(body['ordinal']) is int and body['ordinal'] == ordinal and 0 <= ordinal < cp.rows
        digest = self.suite.shards.leaf(slot, ordinal, body['payload'])
        assert copies.verify(self.suite.copies, cp.copies, slot, ordinal, digest, body['copy'])
        row = json.loads(body['payload'])
        assert type(row) is dict and raw.canonical(row) == body['payload']
        assert set(row) == {'context', 'kind', 'slot', 'key', 'next', 'count', 'head', 'last', 'value', 'event'}
        assert row['context'] == self.suite.source_ctx and type(row['slot']) is int and row['slot'] == slot
        if row['key'] == key:
            return row
        assert row['key'] is None or type(row['key']) is int and row['key'] < key
        assert row['next'] is None or type(row['next']) is int and key < row['next']
        return self.zero(key)
