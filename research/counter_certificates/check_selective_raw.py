#!/usr/bin/env python3
"""Own-raw replay and old-source queries over retained selective index roots.

Exact relation diagnostic, not a signature implementation or security estimate.
The accepted-checkpoint registry models an explicit certification premise.
Private predecessor dictionaries and Python allocation remain runtime oracles.
No benchmark or complete SOTA/novelty claim is made by this module.
"""
import argparse
from collections import Counter
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass, replace
from functools import wraps
from hashlib import sha256
import json
from pathlib import Path

import check_selective_buffer_tree as radix
import check_selective_packed_buffer as packed
import check_selective_retention as retained
from check_incremental_prefix_locator import PrefixLocator
from check_known_gap_history import KnownGapMap, History
from linear_belt import Domains, Manager, Store, verify_inclusion, verify_consistency


MARKER = int.from_bytes(sha256(b'ats-net-belt/raw-marker-key/v1\0').digest(), 'big')
BASE_PROFILE = packed.Profile


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def hash_bytes(value):
    assert type(value) is str and len(value) == 64
    raw = bytes.fromhex(value)
    assert raw.hex() == value
    return raw


def key_for(mapper_id, label):
    assert type(label) is bytes
    key = int.from_bytes(sha256(b'ats-net-belt/key/v1\0'+hash_bytes(mapper_id)+
                               len(label).to_bytes(8, 'big')+label).digest(), 'big')
    assert key != MARKER
    return key


def empty_head(ctx, key):
    enc = b'\0' if key is None else b'\1'+key.to_bytes(32, 'big')
    return sha256(b'ats-net-belt/empty-chain/v1\0'+hash_bytes(ctx)+enc).hexdigest()


def event_value(ctx, key, event, w):
    fields = (event['position'], event['raw_position'], event['label_ordinal'])
    assert all(type(x) is int and 0 <= x < 1 << w for x in fields)
    return sha256(b'ats-net-belt/Event/v1\0'+hash_bytes(ctx)+key.to_bytes(32, 'big')+
                  bytes([event['tag']])+b''.join(x.to_bytes((w+7)//8, 'big') for x in fields)+
                  hash_bytes(event['raw_hash'])).hexdigest()


def chain(ctx, key, count, previous, position, value, w):
    return sha256(b'ats-net-belt/chain/v1\0'+hash_bytes(ctx)+key.to_bytes(32, 'big')+
                  count.to_bytes((w+7)//8, 'big')+hash_bytes(previous)+
                  position.to_bytes((w+7)//8, 'big')+hash_bytes(value)).hexdigest()


def sentinel(ctx):
    return dict(context=ctx, kind='genesis', slot=0, key=None, next=None, count=0,
                head=empty_head(ctx, None), last=-1, value=None, event=None)


class BoundProfile(BASE_PROFILE):
    def __init__(self, b, t, context):
        super().__init__(b, t)
        self.identity += b'\0ats-selective-raw-v1\0'+hash_bytes(context)
        self.nil = self.hash(b'nil', b'')


@contextmanager
def profile_factory(context):
    old = packed.Profile
    packed.Profile = lambda b, t: BoundProfile(b, t, context)
    try:
        yield
    finally:
        packed.Profile = old


class Suite:
    def __init__(self, config, source_profile, b=8, t=1, threshold=64):
        self.config, self.source = deepcopy(config), deepcopy(source_profile)
        assert set(source_profile) == {'version', 'word_bits', 'budget_bits', 'count_limit'}
        assert source_profile['version'] == 'net-belt-raw-v1'
        self.w, self.limit = source_profile['word_bits'], source_profile['count_limit']
        budget = source_profile['budget_bits']
        assert all(type(x) is int for x in (self.w, self.limit, budget, b, t, threshold))
        assert 8 <= self.w <= 64 and 0 < budget < 1 << self.w
        assert 1 < self.limit < (1 << self.w)//8
        assert threshold > 1 and not threshold & (threshold-1)
        for key in ('mapper_id', 'source_id', 'source_format', 'roster_id'):
            hash_bytes(config[key])
        a, f, q = (config[k] for k in ('auditors', 'faults', 'quorum'))
        assert all(type(x) is int for x in (a, f, q)) and 0 <= f < a
        assert q > f and 2*q > a+f and q <= a-f
        self.source_ctx = sha256(b'ats-net-belt/context/v1\0'+canonical((config, source_profile))).hexdigest()
        self.selective = self.index_config(b, t, threshold)
        self.ctx = sha256(b'ats-selective-raw/context/v1\0'+
                          canonical((self.source_ctx, self.selective))).hexdigest()
        self.p = self.index_profile(b, t)
        self.spans = [1]
        shifts = [0]
        while self.spans[-1]*b < self.p.limit:
            self.spans.append(self.spans[-1]*b)
            shifts.append(shifts[-1]+b.bit_length()-1)
        self.p.radix_shifts = tuple(shifts)
        self.raw, self.rows = Domains(self.source_ctx, 'raw'), Domains(self.source_ctx, 'row')

    def index_config(self, b, t, threshold):
        return dict(version='ats-selective-raw-v1', fanout=b, packing=t, freeze=threshold)

    def index_profile(self, b, t):
        return BoundProfile(b, t, self.ctx)

    def make_store(self):
        return retained.Store()

    def make_index(self, store):
        with profile_factory(self.ctx):
            return retained.StreamingIndex(self.p.b, self.p.t, store)

    def make_archive(self, store):
        return retained.Archive(store, self.spans)

    def make_replay_index(self):
        return ReplayIndex(self)

    def make_locator(self, seed):
        return PrefixLocator(256, seed, self.w)

    def verify_index(self, root, slot, proof):
        return radix.verify(self.p, self.spans, root, slot, proof)


@dataclass(frozen=True)
class Snapshot:
    context: str
    raw_count: int
    events: int
    raw_root: bytes
    row_root: bytes
    index_root: bytes
    index: radix.Checkpoint

    @property
    def rows(self): return self.index.assignments

    @property
    def slots(self): return self.index.distinct

    def identity(self, p):
        return sha256(b'ats-selective-raw/checkpoint/v1\0'+hash_bytes(self.context)+
                      p.words(self.raw_count, self.events)+self.raw_root+self.row_root+
                      self.index_root+self.index.encode(p)).digest()


def snapshot(suite, raw, rows, events, pair):
    return Snapshot(suite.ctx, raw.count, events, raw.root, rows.root, *pair)


class Certification:
    """Test trust boundary: own-byte agreement, not signatures/nonforking storage."""
    def __init__(self, suite):
        self.suite, self.accepted, self.checks = suite, set(), 0

    def attest(self, cp, replayers):
        assert len({id(r) for r in replayers}) == len(replayers)
        assert len(replayers) >= self.suite.config['quorum']
        assert all(r.suite.ctx == self.suite.ctx and r.accepts(cp) for r in replayers)
        self.accepted.add(cp.identity(self.suite.p))

    def require(self, cp):
        self.checks += 1
        assert cp.context == self.suite.ctx and cp.identity(self.suite.p) in self.accepted


class ReplayIndex:
    """Independent high-level transitions, retaining only current nodes/pages."""
    def __init__(self, suite):
        self.p, self.spans = suite.p, suite.spans
        self.nodes, self.next_header = [], 0
        self.rows = self.distinct = 0
        self.ledger = packed.Ledger(self.p)
        self.root = self.create(0, 0, None)

    def seal(self, node):
        a, b = node.pending.checkpoints[-1], node.directory.checkpoints[-1]
        header = radix.NodeHeader(node.owner, self.next_header, node.level, node.lo, node.span,
                                  node.highwater, a[1].serial, a[0], b[1].serial, b[0])
        node.ref = radix.Ref(node.owner, self.next_header,
                            self.ledger.hash(b'selective-radix-node-v1', header.encode(self.p)))
        self.next_header += 1
        for part in (node.pending, node.directory):
            if not isinstance(part.checkpoints, retained.Recent):
                part.checkpoints = retained.Recent(part.checkpoints)
            if not isinstance(part.pages, retained.LivePages):
                part.pages = retained.LivePages(part.pages)
        node.pending.pages.prune(node.pending.base.page, node.pending.fresh.number)
        node.directory.pages.prune(node.directory.base.page, node.directory.fresh)

    def create(self, level, lo, parent):
        node = radix.Node(self.p, len(self.nodes), level, lo, self.spans[level], parent)
        self.nodes.append(node)
        self.seal(node)
        return node

    def assign(self, slot):
        p = self.p
        assert packed.integer(slot, p.limit) and slot <= self.distinct
        assert self.rows+1 < p.limit and slot < self.spans[-1]
        assert self.next_header <= (p.limit >> 3)-p.p-p.b-self.root.level-4
        if slot >= self.root.span:
            self.root = self.create(self.root.level+1, 0, self.root)
        self.distinct += int(slot == self.distinct)
        # Explicit descent followed by unwinding; no producer transition calls.
        node, batch, stack = self.root, [(slot, self.rows)], []
        while True:
            assert len(batch) == (1 if not stack else p.t)
            assert len({key for key, row in batch}) == len(batch)
            if stack:
                assert [v for k, v in batch] == sorted(v for k, v in batch)
                assert batch[0][1] >= node.highwater
            for key, row in batch:
                assert node.lo <= key < node.lo+node.span
                node.pending.edit(key, row)
                digit = (key-node.lo)//self.spans[node.level-1] if node.level else 0
                node.queues.touch(node.pending.handles[key], digit)
                node.highwater = max(node.highwater, row+1)
            if node.pending.order.count <= 2*p.b*p.t:
                node.pending.capture()
                self.seal(node)
                break
            digit, batch = node.queues.first, []
            assert node.level > 0 and digit is not None
            for _ in range(p.t):
                handle = node.queues.head[digit]
                field = node.pending.values[handle]
                batch.append((field.key, field.row))
                node.queues.remove(handle)
                node.pending.edit(field.key, None)
            child = node.children[digit]
            if child is None:
                descendant = self.create(node.level-1, node.lo+digit*self.spans[node.level-1], None)
                node.children[digit] = descendant.owner
            else:
                descendant = self.nodes[child]
                assert node.directory.values[digit] == descendant.ref
            stack.append((node, digit))
            node = descendant
        while stack:
            parent, digit = stack.pop()
            parent.directory.set(digit, node.ref)
            parent.pending.capture()
            self.seal(parent)
            node = parent
        self.rows += 1

    def checkpoint(self, publication):
        assert packed.integer(publication, self.p.limit)
        cp = radix.Checkpoint(publication, self.rows, self.distinct, self.root.level, self.root.ref)
        return self.p.hash(b'selective-radix-checkpoint-v1', cp.encode(self.p)), cp


class Replay:
    """Consumes its own raw bytes; no producer rows, proof or helper inputs."""
    def __init__(self, suite, mapper):
        self.suite, self.mapper, self.index = suite, mapper, suite.make_replay_index()
        self.raw, self.rows = Manager(suite.raw, False, suite.limit), Manager(suite.rows, False, suite.limit)
        self.locator = suite.make_locator(631)
        self.current = [sentinel(suite.source_ctx)]
        self.events, self.poisoned = 0, False
        self.install(self.current[0])

    def install(self, row):
        self.rows.append_leaf(self.suite.rows.leaf(canonical(row)))
        self.index.assign(row['slot'])

    def append(self, raw):
        assert not self.poisoned and type(raw) is bytes
        try:
            s = self.suite
            projected = list(self.mapper(raw))
            assert all(type(label) is bytes for label in projected)
            normalized = sorted(set(key_for(s.config['mapper_id'], label) for label in projected))
            raw_hash = s.raw.leaf(raw).hex()
            for k in range(-1, len(normalized)):
                key = MARKER if k == -1 else normalized[k]
                found = self.locator.locate(key)
                assert self.events+1 < s.limit
                if found.found is None:
                    slot = len(self.current)
                    previous = None
                    predecessor = self.current[0 if found.pred is None else found.pred.value]
                    successor = predecessor['next']
                else:
                    slot = found.found.value
                    previous = self.current[slot]
                    successor = previous['next']
                event = dict(position=self.events, raw_position=self.raw.count,
                             label_ordinal=len(normalized) if k == -1 else k,
                             tag=int(k != -1), raw_hash=raw_hash)
                count = 1 if previous is None else previous['count']+1
                head = empty_head(s.source_ctx, key) if previous is None else previous['head']
                value = event_value(s.source_ctx, key, event, s.w)
                next_row = dict(context=s.source_ctx, kind='event', slot=slot, key=key, next=successor,
                                count=count, head=chain(s.source_ctx, key, count, head, self.events, value, s.w),
                                last=self.events, value=value, event=event)
                assert self.rows.count+1+int(previous is None) <= s.limit
                if previous is None:
                    self.current.append(next_row)
                    self.locator.insert(key, slot, found)
                else:
                    self.current[slot] = next_row
                self.install(next_row)
                if previous is None:
                    repair = dict(predecessor, kind='repair', next=key)
                    self.current[repair['slot']] = repair
                    self.install(repair)
                self.events += 1
            self.raw.append_leaf(hash_bytes(raw_hash))
            assert self.rows.count == self.events+len(self.current)
        except Exception:
            self.poisoned = True
            raise

    def expected(self, publication):
        assert not self.poisoned
        return snapshot(self.suite, self.raw, self.rows, self.events, self.index.checkpoint(publication))

    def accepts(self, cp):
        try:
            return type(cp) is Snapshot and cp == self.expected(cp.index.publication)
        except (AssertionError, ValueError, TypeError, AttributeError):
            return False


class InjectedFailure(RuntimeError):
    pass


class Producer:
    def __init__(self, suite, mapper):
        self.suite, self.mapper = suite, mapper
        self.store = suite.make_store()
        self.index = suite.make_index(self.store)
        assert self.index.p.identity == suite.p.identity
        self.archive = suite.make_archive(self.store)
        self.index.checkpoints.clear()  # Empty index is not a raw-source publication.
        self.raw, self.rows = Store(suite.raw, suite.limit), Store(suite.rows, suite.limit)
        self.current, self.postings = [sentinel(suite.source_ctx)], [[]]
        self.locator, self.keys = suite.make_locator(379), KnownGapMap(256, suite.w)
        self.events, self.poisoned, self.pending, self.retention = 0, False, None, None
        self.accepted = {}
        self.assign(self.current[0])
        self.prepare()
        self.retention = retained.Retention(self.index, suite.selective['freeze'])

    def fail(self, at, fault):
        if at == fault:
            raise InjectedFailure(at)

    def assign(self, row):
        before = self.store.work['allocated_objects']
        self.rows.append(canonical(row))
        self.index.assign(row['slot'])
        if self.retention is not None:
            self.retention.boundary(self.store.work['allocated_objects']-before)

    def append(self, raw, fault=None):
        assert not self.poisoned and self.pending is None and type(raw) is bytes
        try:
            s = self.suite
            raw_hash = self.raw.domains.leaf(raw)
            labels = list(self.mapper(raw))
            assert all(type(label) is bytes for label in labels)
            ordered, keys = sorted(key_for(s.config['mapper_id'], x) for x in labels), []
            for key in ordered:
                if not keys or key != keys[-1]:
                    keys.append(key)
            for ordinal, key in [(-1, MARKER)]+list(enumerate(keys)):
                assert self.events+1 < s.limit
                where = self.locator.locate(key)
                found = None if where.found is None else where.found.value
                pred = None if where.pred is None else where.pred.value
                succ = None if where.succ is None else where.succ.value
                slot = len(self.current) if found is None else found.slot
                predecessor = self.current[0 if pred is None else pred.slot]
                prior = None if found is None else self.current[slot]
                desc = dict(position=self.events, raw_position=self.raw.count,
                            label_ordinal=len(keys) if key == MARKER else ordinal,
                            tag=int(key != MARKER), raw_hash=raw_hash.hex())
                value = event_value(s.source_ctx, key, desc, s.w)
                count = 1 if prior is None else prior['count']+1
                previous = empty_head(s.source_ctx, key) if prior is None else prior['head']
                row = dict(context=s.source_ctx, kind='event', slot=slot, key=key,
                           next=predecessor['next'] if prior is None else prior['next'], count=count,
                           head=chain(s.source_ctx, key, count, previous, self.events, value, s.w),
                           last=self.events, value=value, event=desc)
                assert self.rows.count+1+int(prior is None) <= s.limit
                live = self.keys.advance(key, slot, found, pred, succ)
                if found is None:
                    self.locator.insert(key, live, where)
                    self.current.append(row)
                    self.postings.append([])
                else:
                    self.current[slot] = row
                ordinal = self.rows.count
                self.assign(row)
                self.fail('after_key_row', fault)
                if found is None:
                    repaired = dict(predecessor, kind='repair', next=key)
                    self.current[repaired['slot']] = repaired
                    self.assign(repaired)
                    self.fail('after_predecessor_row', fault)
                self.postings[slot].append(ordinal)
                self.events += 1
                self.fail('after_event', fault)
            assert self.rows.count == self.events+len(self.current)
            self.raw.append(raw, prehashed=raw_hash)
            self.fail('after_raw_tree', fault)
        except Exception:
            self.poisoned = True
            raise

    def prepare(self, fault=None):
        assert not self.poisoned and self.pending is None
        try:
            self.index.publish()
            self.fail('after_index_capture', fault)
            self.pending = snapshot(self.suite, self.raw.manager, self.rows.manager,
                                    self.events, self.index.checkpoints[-1])
            return self.pending
        except Exception:
            self.poisoned = True
            raise

    def accept(self, cp, certification, fault=None):
        assert not self.poisoned and self.pending is not None
        try:
            self.fail('before_accept', fault)
            assert cp == self.pending
            certification.require(cp)
            self.retention.install((cp.index_root, cp.index), True)
            self.accepted[cp.index.publication] = cp
            self.pending = None
        except Exception:
            self.poisoned = True
            raise

    def original(self, cp):
        assert self.accepted[cp.index.publication] == cp

    def selected(self, cp):
        self.original(cp)
        pair = self.retention.choose((cp.index_root, cp.index))
        return self.accepted[pair[1].publication]

    def row(self, ordinal):
        return json.loads(self.rows.items[ordinal])

    def row_proof(self, cp, ordinal):
        return dict(index=ordinal, payload=self.rows.items[ordinal],
                    siblings=self.rows.inclusion(ordinal, cp.rows))

    def key_at(self, cp, key):
        slot, pred, _ = History(self.keys.roots).find(cp.events, key)
        slot = slot if slot is not None else (0 if pred is None else pred)
        proof = self.archive.prove(cp.index, slot)
        ok, ordinal = self.suite.verify_index(cp.index_root, slot, proof)
        assert ok and ordinal is not None
        return self.row(ordinal), dict(slot=slot, index=proof, row=self.row_proof(cp, ordinal))

    def before(self, refs, count, raw_boundary):
        lo, hi = 0, count
        while lo < hi:
            mid = (lo+hi)//2
            if self.row(refs[mid])['event']['raw_position'] < raw_boundary:
                lo = mid+1
            else:
                hi = mid
        return lo

    def old_head(self, old, key):
        selected = self.selected(old)
        row, key_proof = self.key_at(selected, key)
        refs = self.postings[row['slot']] if row['key'] == key else []
        count = row['count'] if row['key'] == key else 0
        c = self.before(refs, count, old.raw_count)
        proof = dict(selected=selected, extension=self.extension(old, selected), key=key_proof,
                     count=c, anchor=None if not c else self.row_proof(selected, refs[c-1]),
                     successor=self.row_proof(selected, refs[c]) if c < count else None)
        return proof, refs, c

    def record(self, row):
        e = row['event']
        return dict(event_position=e['position'], raw_position=e['raw_position'],
                    label_ordinal=e['label_ordinal'], raw=self.raw.items[e['raw_position']])

    def latest(self, cp, key):
        head, refs, c = self.old_head(cp, key)
        return dict(head=head, record=None if not c else self.record(self.row(refs[c-1])))

    def range(self, cp, key, x, y):
        assert 0 <= x <= y <= cp.raw_count
        head, refs, c = self.old_head(cp, key)
        lower, upper = self.before(refs, c, x), self.before(refs, c, y)
        def anchor(count):
            return None if count == 0 else self.row_proof(head['selected'], refs[count-1])
        return dict(head=head, L=lower, U=upper, lower=anchor(lower), upper=anchor(upper),
                    successor=anchor(upper+1) if upper < c else None,
                    records=[self.record(self.row(refs[i])) for i in range(lower, upper)])

    def positional(self, cp, position):
        self.original(cp)
        return dict(raw=self.raw.items[position], siblings=self.raw.inclusion(position, cp.raw_count))

    def extension(self, old, new):
        self.original(old)
        self.original(new)
        if old.raw_count == new.raw_count:
            return None
        return dict(raw=self.raw.consistency(old.raw_count, new.raw_count),
                    rows=self.rows.consistency(old.rows, new.rows))

    def detach(self):
        self.index, self.current, self.locator = None, None, None
        self.retention.writer = None
        self.keys.root = None
        for store in (self.raw, self.rows):
            store.manager.peaks = store.manager.regions = store.manager.pairs = None


def reject_errors(method):
    @wraps(method)
    def guarded(*args, **kwargs):
        try:
            return method(*args, **kwargs)
        except (AssertionError, ValueError, TypeError, KeyError, IndexError, OverflowError, AttributeError):
            return None
    return guarded


class Reader:
    def __init__(self, suite, certification):
        self.suite, self.certification = suite, certification

    def checkpoint(self, cp):
        s = self.suite
        assert type(cp) is Snapshot and cp.context == s.ctx and type(cp.index) is radix.Checkpoint
        assert all(type(x) is int for x in (cp.raw_count, cp.events, cp.rows, cp.slots))
        assert 0 <= cp.raw_count <= cp.events < s.limit and 1 <= cp.slots <= cp.rows <= s.limit
        assert cp.rows == cp.events+cp.slots
        assert all(type(h) is bytes and len(h) == 32 for h in (cp.raw_root, cp.row_root))
        assert type(cp.index_root) is bytes and len(cp.index_root) == s.p.digest_bytes
        i = cp.index
        assert all(packed.integer(x, s.p.limit) for x in (i.publication, i.height))
        assert radix.valid_ref(s.p, i.root) and i.height < len(s.spans)
        assert cp.slots <= s.spans[i.height] and (not i.height or cp.slots > s.spans[i.height-1])
        assert s.p.hash(b'selective-radix-checkpoint-v1', i.encode(s.p)) == cp.index_root
        if cp.raw_count == 0:
            assert cp.events == 0 and cp.slots == cp.rows == 1
            assert cp.raw_root == s.raw.empty and cp.row_root == s.rows.leaf(canonical(sentinel(s.source_ctx)))
        else:
            assert cp.slots >= 2

    def row(self, cp, opening):
        assert set(opening) == {'index', 'payload', 'siblings'}
        verify_inclusion(self.suite.rows, opening['payload'], opening['index'], cp.rows,
                         cp.row_root, opening['siblings'])
        row = json.loads(opening['payload'])
        assert canonical(row) == opening['payload']
        assert set(row) == {'context', 'kind', 'slot', 'key', 'next', 'count', 'head', 'last', 'value', 'event'}
        assert row['context'] == self.suite.source_ctx and row['kind'] in ('genesis', 'event', 'repair')
        slot, key, count = row['slot'], row['key'], row['count']
        assert type(slot) is int and 0 <= slot < cp.slots
        successor = row['next']
        assert successor is None or type(successor) is int and 0 <= successor < 1 << 256
        hash_bytes(row['head'])
        if key is None:
            assert slot == 0 and type(count) is int and count == 0 and row['last'] == -1
            assert row['event'] is None and row['value'] is None and row['kind'] != 'event'
            assert row['head'] == empty_head(self.suite.source_ctx, None)
        else:
            assert type(key) is int and 0 <= key < 1 << 256 and slot > 0
            assert successor is None or key < successor
            assert type(count) is int and 1 <= count <= cp.raw_count and row['kind'] != 'genesis'
            e = row['event']
            assert set(e) == {'position', 'raw_position', 'label_ordinal', 'tag', 'raw_hash'}
            assert all(type(e[k]) is int for k in ('position', 'raw_position', 'label_ordinal', 'tag'))
            assert type(row['last']) is int and 0 <= e['position'] == row['last'] < cp.events
            assert 0 <= e['raw_position'] < cp.raw_count and 0 <= e['label_ordinal'] < cp.events
            assert e['tag'] == int(key != MARKER)
            assert row['value'] == event_value(self.suite.source_ctx, key, e, self.suite.w)
        return row

    def key(self, cp, key, proof):
        assert type(key) is int and 0 <= key < 1 << 256 and key != MARKER
        assert set(proof) == {'slot', 'index', 'row'}
        ok, ordinal = self.suite.verify_index(cp.index_root, proof['slot'], proof['index'])
        assert ok and ordinal is not None and proof['row']['index'] == ordinal
        row = self.row(cp, proof['row'])
        assert row['slot'] == proof['slot']
        if row['key'] == key:
            return row
        assert row['key'] is None or row['key'] < key
        assert row['next'] is None or key < row['next']
        return self.zero(key)

    def zero(self, key):
        return dict(count=0, head=empty_head(self.suite.source_ctx, key), last=-1,
                    event=dict(raw_position=-1), value=None)

    @staticmethod
    def same_head(a, b):
        assert all(a[k] == b[k] for k in ('count', 'head', 'last', 'event', 'value'))

    def event(self, selected, key, count, proof):
        assert type(count) is int and count > 0
        row = self.row(selected, proof)
        assert row['kind'] == 'event' and row['key'] == key and row['count'] == count
        return row

    def old_head(self, old, key, proof):
        self.checkpoint(old)
        assert set(proof) == {'selected', 'extension', 'key', 'count', 'anchor', 'successor'}
        selected = proof['selected']
        self.checkpoint(selected)
        if selected != old:
            self.certification.require(selected)
        if old.rows < self.suite.selective['freeze']:
            assert selected == old
        else:
            assert old.rows <= selected.rows < 2*old.rows
        assert self.extension(old, selected, proof['extension']) is True
        current = self.key(selected, key, proof['key'])
        c = proof['count']
        assert type(c) is int and 0 <= c <= current['count']
        if c:
            head = self.event(selected, key, c, proof['anchor'])
            assert proof['anchor']['index'] < old.rows and head['event']['raw_position'] < old.raw_count
        else:
            assert proof['anchor'] is None
            head = self.zero(key)
        if c < current['count']:
            successor = self.event(selected, key, c+1, proof['successor'])
            assert proof['successor']['index'] >= old.rows
            assert successor['event']['raw_position'] >= old.raw_count and successor['last'] > head['last']
        else:
            assert proof['successor'] is None
            self.same_head(head, current)
        return head, selected

    def record(self, cp, key, record):
        assert set(record) == {'event_position', 'raw_position', 'label_ordinal', 'raw'}
        e, r, l = (record[k] for k in ('event_position', 'raw_position', 'label_ordinal'))
        assert all(type(x) is int for x in (e, r, l)) and type(record['raw']) is bytes
        assert 0 <= e < cp.events and 0 <= r < cp.raw_count and 0 <= l < cp.events
        event = dict(position=e, raw_position=r, label_ordinal=l, tag=1,
                     raw_hash=self.suite.raw.leaf(record['raw']).hex())
        return event, event_value(self.suite.source_ctx, key, event, self.suite.w)

    @reject_errors
    def latest(self, cp, key, proof):
        assert set(proof) == {'head', 'record'}
        head, _ = self.old_head(cp, key, proof['head'])
        if not head['count']:
            assert proof['record'] is None
            return False, None
        event, value = self.record(cp, key, proof['record'])
        assert event == head['event'] and value == head['value']
        return True, proof['record']

    @reject_errors
    def suffix_absence(self, cp, key, start, proof):
        assert type(start) is int and 0 <= start <= cp.raw_count
        result = self.latest(cp, key, proof)
        assert result is not None
        return not result[0] or result[1]['raw_position'] < start

    def anchor(self, old, selected, key, count, proof, latest):
        if not count:
            assert proof is None
            return self.zero(key)
        row = self.event(selected, key, count, proof)
        assert proof['index'] < old.rows and row['event']['raw_position'] < old.raw_count
        if count == latest['count']:
            self.same_head(row, latest)
        return row

    @reject_errors
    def range(self, cp, key, x, y, proof):
        assert set(proof) == {'head', 'L', 'U', 'lower', 'upper', 'successor', 'records'}
        assert type(x) is int and type(y) is int and 0 <= x <= y <= cp.raw_count
        latest, selected = self.old_head(cp, key, proof['head'])
        c, lower, upper = latest['count'], proof['L'], proof['U']
        assert type(lower) is int and type(upper) is int and 0 <= lower <= upper <= c
        a = self.anchor(cp, selected, key, lower, proof['lower'], latest)
        b = self.anchor(cp, selected, key, upper, proof['upper'], latest)
        assert a['event']['raw_position'] < x and b['event']['raw_position'] < y
        if upper < c:
            successor = self.anchor(cp, selected, key, upper+1, proof['successor'], latest)
            assert successor['event']['raw_position'] >= y and successor['last'] > b['last']
        else:
            assert proof['successor'] is None and b['head'] == latest['head']
        records = proof['records']
        assert type(records) is list and len(records) == upper-lower
        head, previous_raw, previous_event = a['head'], a['event']['raw_position'], a['last']
        for count, record in enumerate(records, lower+1):
            event, value = self.record(cp, key, record)
            assert x <= event['raw_position'] < y and event['raw_position'] > previous_raw
            assert event['position'] > previous_event
            head = chain(self.suite.source_ctx, key, count, head, event['position'], value, self.suite.w)
            previous_raw, previous_event = event['raw_position'], event['position']
        assert (head, previous_raw, previous_event) == (b['head'], b['event']['raw_position'], b['last'])
        return records

    @reject_errors
    def positional(self, cp, position, proof):
        self.checkpoint(cp)
        assert set(proof) == {'raw', 'siblings'} and type(proof['raw']) is bytes
        verify_inclusion(self.suite.raw, proof['raw'], position, cp.raw_count, cp.raw_root, proof['siblings'])
        return proof['raw']

    @reject_errors
    def extension(self, old, new, proof):
        self.checkpoint(old)
        self.checkpoint(new)
        assert old.raw_count <= new.raw_count and old.events <= new.events and old.slots <= new.slots
        if old.raw_count == new.raw_count:
            assert (old.events, old.rows, old.slots, old.raw_root, old.row_root, old.index.height, old.index.root) == (
                new.events, new.rows, new.slots, new.raw_root, new.row_root, new.index.height, new.index.root)
            assert proof is None
        else:
            assert old.events < new.events and old.rows < new.rows
            assert set(proof) == {'raw', 'rows'}
            verify_consistency(self.suite.raw, old.raw_count, old.raw_root, new.raw_count, new.raw_root, proof['raw'])
            verify_consistency(self.suite.rows, old.rows, old.row_root, new.rows, new.row_root, proof['rows'])
        return True


def encode_record(labels, payload=b''):
    return len(labels).to_bytes(4, 'big')+b''.join(len(x).to_bytes(4, 'big')+x for x in labels)+payload


def decode_labels(raw):
    assert len(raw) >= 4
    count, at, labels = int.from_bytes(raw[:4], 'big'), 4, []
    for _ in range(count):
        assert at+4 <= len(raw)
        size = int.from_bytes(raw[at:at+4], 'big')
        at += 4
        assert at+size <= len(raw)
        labels.append(raw[at:at+size])
        at += size
    return labels


def example_suite(b=8, t=1, threshold=64):
    config = {k: sha256(k.encode()).hexdigest() for k in
              ('mapper_id', 'source_id', 'source_format', 'roster_id')}
    config.update(auditors=4, faults=1, quorum=3)
    return Suite(config, dict(version='net-belt-raw-v1', word_bits=16,
                              budget_bits=256, count_limit=8191), b, t, threshold)


def expanded(raws, suite):
    """Literal prefix oracle: no producer index, rows, chains or helper input."""
    result, position = {}, 0
    for raw_position, raw in enumerate(raws):
        keys = sorted({key_for(suite.config['mapper_id'], x) for x in decode_labels(raw)})
        position += 1  # The raw marker precedes every record's canonical labels.
        for ordinal, key in enumerate(keys):
            result.setdefault(key, []).append(dict(event_position=position, raw_position=raw_position,
                                                   label_ordinal=ordinal, raw=raw))
            position += 1
    return result


def publish(producer, replayers, certification, counts):
    cp = producer.pending if producer.pending is not None else producer.prepare()
    certification.attest(cp, replayers)
    producer.accept(cp, certification)
    counts['own_byte_checkpoint_agreements'] += len(replayers)
    return cp


def check_fixture(b, t, length, counts, suite_factory=example_suite):
    suite = suite_factory(b, t)
    producer = Producer(suite, decode_labels)
    replayers = [Replay(suite, decode_labels) for _ in range(suite.config['quorum'])]
    certification = Certification(suite)
    checkpoints = [publish(producer, replayers, certification, counts)]
    raws = []
    labels = [b'key:'+str(i).encode() for i in range(48)]
    large_label = b'large\0'+bytes(range(256))*16
    for i in range(length):
        if i == 5:
            selected = labels+[large_label, large_label, b'']
        elif i == length//2:
            selected = [b'future:'+str(j).encode() for j in range(70)]
        elif i % 11 == 0:
            selected = []
        else:
            selected = [labels[(i*7+j*13) % len(labels)] for j in range(5)]
            selected += selected[:2]
        raw = encode_record(selected, b'\0payload:'+i.to_bytes(4, 'big'))
        raws.append(raw)
        producer.append(raw)
        for replay in replayers:
            replay.append(raw)
        assert all(r.index.root.ref == producer.index.root.ref for r in replayers)
        counts['independent_index_root_agreements'] += len(replayers)
        if i < 9 or i % 7 == 0 or i+1 == length:
            checkpoints.append(publish(producer, replayers, certification, counts))
        if i in (6, length//2, length-1):
            checkpoints.append(publish(producer, replayers, certification, counts))
            counts['repeated_raw_boundary_publications'] += 1
    # Current replay has no chronological archive or per-assignment header arrays.
    for replay in replayers:
        assert replay.raw.archive is replay.rows.archive is None
        assert not any(hasattr(replay.index, k) for k in
                       ('headers', 'source_slots', 'origin_heights', 'root_refs', 'checkpoints', 'moves'))
        for node in replay.index.nodes:
            assert len(node.pending.pages.live) <= 2 and len(node.directory.pages.live) <= 2
            assert isinstance(node.pending.checkpoints, retained.Recent)
            assert isinstance(node.directory.checkpoints, retained.Recent)
        counts['current_only_replay_states'] += 1
    reader = Reader(suite, certification)
    automatic = len(producer.retention.collections)
    producer.retention.boundary(force=True)
    collections = deepcopy(producer.retention.collections)
    live_objects = len(producer.store.young)+len(producer.store.frozen)
    # Dropping the writer and all replayers prevents a current-state query oracle.
    replayers.clear()
    producer.detach()
    query_labels = labels[:5]+[large_label, b'', b'future:0', b'future:69', b'never-created']
    witnesses = {}
    for cp in checkpoints:
        expected = expanded(raws[:cp.raw_count], suite)
        selected = producer.selected(cp)
        if selected != cp:
            counts['queries_using_later_checkpoint'] += 1
        if selected.raw_count == cp.raw_count and selected != cp:
            counts['repeated_checkpoint_equal_extension'] += 1
        for label in query_labels:
            key = key_for(suite.config['mapper_id'], label)
            entries = expected.get(key, [])
            proof = producer.latest(cp, key)
            answer = reader.latest(cp, key, proof)
            assert answer == (bool(entries), entries[-1] if entries else None)
            counts['detached_latest_queries'] += 1
            for start in sorted({0, cp.raw_count//2, cp.raw_count}):
                assert reader.suffix_absence(cp, key, start, proof) == (
                    not entries or entries[-1]['raw_position'] < start)
                counts['suffix_absence_queries'] += 1
            bad = deepcopy(proof)
            if entries:
                bad['record']['raw'] += b'altered'
            else:
                bad['record'] = dict(event_position=0, raw_position=0, label_ordinal=0, raw=b'bad')
            assert reader.latest(cp, key, bad) is None
            counts['altered_latest_rejections'] += 1
            for x, y in sorted({(0, cp.raw_count), (0, 0), (cp.raw_count, cp.raw_count),
                                (cp.raw_count//3, 2*cp.raw_count//3),
                                (cp.raw_count//2, cp.raw_count//2)}):
                proof_range = producer.range(cp, key, x, y)
                expected_range = [e for e in entries if x <= e['raw_position'] < y]
                assert reader.range(cp, key, x, y, proof_range) == expected_range
                counts['complete_range_queries'] += 1
                if expected_range:
                    bad_range = deepcopy(proof_range)
                    bad_range['records'].pop(len(expected_range)//2)
                    assert reader.range(cp, key, x, y, bad_range) is None
                    counts['omitted_range_record_rejections'] += 1
                    bad_range = deepcopy(proof_range)
                    bad_range['records'][0]['raw'] += b'altered'
                    assert reader.range(cp, key, x, y, bad_range) is None
                    counts['altered_range_record_rejections'] += 1
            if selected.raw_count > cp.raw_count:
                later = expanded(raws[:selected.raw_count], suite).get(key, [])
                if (later[-1:] != entries[-1:]):
                    counts['later_answer_differs_from_original'] += 1
                    witnesses.setdefault('bridge', (cp, key, proof))
                if not entries and later:
                    counts['future_key_old_absence'] += 1
                if proof['head']['successor'] is not None:
                    witnesses.setdefault('successor', (cp, key, proof))
            if proof['head']['key']['row']['payload'].find(b'"kind":"repair"') >= 0 and entries:
                witnesses.setdefault('repair', (cp, key, proof))
        for position in sorted({0, cp.raw_count//2, cp.raw_count-1}) if cp.raw_count else []:
            pp = producer.positional(cp, position)
            assert reader.positional(cp, position, pp) == raws[position]
            counts['original_positional_queries'] += 1
        ep = producer.extension(cp, selected)
        assert reader.extension(cp, selected, ep) is True
        counts['original_to_selected_extensions'] += 1
    for old, new in zip(checkpoints, checkpoints[1:]):
        assert reader.extension(old, new, producer.extension(old, new)) is True
        counts['adjacent_original_extensions'] += 1

    assert 'bridge' in witnesses and 'successor' in witnesses
    cp, key, proof = witnesses['bridge']
    for field in ('raw', 'rows'):
        bad = deepcopy(proof)
        bad['head']['extension'][field] = []
        assert reader.latest(cp, key, bad) is None
        bad = deepcopy(proof)
        del bad['head']['extension'][field]
        assert reader.latest(cp, key, bad) is None
        counts['missing_prefix_bridge_rejections'] += 2
    empty_registry = Certification(suite)
    assert Reader(suite, empty_registry).latest(cp, key, proof) is None
    counts['uncertified_selected_root_rejections'] += 1
    bad = deepcopy(proof)
    selected = bad['head']['selected']
    bad['head']['selected'] = replace(selected, context='00'*32)
    assert reader.latest(cp, key, bad) is None
    counts['foreign_context_rejections'] += 1
    bad = deepcopy(proof)
    bad['head']['selected'] = replace(selected, row_root=bytes(32))
    assert reader.latest(cp, key, bad) is None
    counts['wrong_selected_root_rejections'] += 1

    cp, key, proof = witnesses['successor']
    bad = deepcopy(proof)
    bad['head']['successor'] = None
    assert reader.latest(cp, key, bad) is None
    counts['missing_adjacent_successor_rejections'] += 1
    bad = deepcopy(proof)
    bad['head']['count'] += 1
    assert reader.latest(cp, key, bad) is None
    counts['wrong_count_rejections'] += 1
    selected = proof['head']['selected']
    _, refs, c = producer.old_head(cp, key)
    if c+2 <= len(refs) and refs[c+1] < selected.rows:
        bad = deepcopy(proof)
        bad['head']['successor'] = producer.row_proof(selected, refs[c+1])
        assert reader.latest(cp, key, bad) is None
        counts['nonadjacent_successor_rejections'] += 1
    bad = deepcopy(proof)
    bad['head']['count'] = c+1
    bad['head']['anchor'] = bad['head']['successor']
    bad['head']['successor'] = None
    assert reader.latest(cp, key, bad) is None
    counts['future_anchor_as_old_latest_rejections'] += 1
    if 'repair' in witnesses:
        cp, key, proof = witnesses['repair']
        bad = deepcopy(proof)
        bad['head']['anchor'] = bad['head']['key']['row']
        assert reader.latest(cp, key, bad) is None
        counts['repair_as_event_rejections'] += 1
    assert reader.latest(cp, MARKER, proof) is None
    counts['raw_marker_query_rejections'] += 1
    return dict(fanout=b, packing=t, raw_records=len(raws), events=producer.events,
                assignments=producer.rows.count, checkpoints=len(checkpoints),
                automatic_collections=automatic, collections=collections,
                retained_objects=live_objects, certificate_checks=certification.checks)


def check_failures(counts, suite_factory=example_suite):
    for stage in ('after_key_row', 'after_predecessor_row', 'after_event',
                  'after_raw_tree', 'after_index_capture', 'before_accept'):
        suite = suite_factory()
        p, cert = Producer(suite, decode_labels), Certification(suite)
        rs = [Replay(suite, decode_labels) for _ in range(3)]
        cps = [publish(p, rs, cert, counts)]
        raws = []
        for i in range(18):
            raw = encode_record([b'a', b'b'+str(i).encode()], i.to_bytes(2, 'big'))
            raws.append(raw)
            p.append(raw)
            for replay in rs:
                replay.append(raw)
            cps.append(publish(p, rs, cert, counts))
        anchor_snapshot = dict(p.retention.anchors)
        try:
            raw = encode_record([b'unaccepted-new-key'], b'stopped')
            p.append(raw, stage if stage.startswith('after_') and stage != 'after_index_capture' else None)
            for replay in rs:
                replay.append(raw)
            cp = p.prepare(stage)
            cert.attest(cp, rs)
            p.accept(cp, cert, stage)
            raise RuntimeError('failure stage did not fire')
        except InjectedFailure:
            counts['injected_failed_advances'] += 1
        assert p.poisoned and p.retention.anchors == anchor_snapshot
        for operation in (lambda: p.append(encode_record([])), lambda: p.prepare()):
            try:
                operation()
                raise RuntimeError('poisoned producer resumed')
            except AssertionError:
                counts['poisoned_resume_rejections'] += 1
        p.retention.boundary(force=True)
        p.detach()
        reader = Reader(suite, cert)
        key = key_for(suite.config['mapper_id'], b'a')
        for cp in cps:
            expected = expanded(raws[:cp.raw_count], suite).get(key, [])
            assert reader.latest(cp, key, p.latest(cp, key)) == (bool(expected), expected[-1] if expected else None)
            counts['accepted_queries_after_failed_advance'] += 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    counts = Counter()
    fixtures = [check_fixture(8, 1, 340, counts), check_fixture(4, 2, 170, counts)]
    check_failures(counts)
    assert sum(f['automatic_collections'] for f in fixtures) > 0
    assert counts['nonadjacent_successor_rejections'] > 0
    assert counts['repair_as_event_rejections'] > 0
    assert counts['future_key_old_absence'] > 0
    dependencies = {str(Path(module.__file__).resolve()): sha256(Path(module.__file__).read_bytes()).hexdigest()
                    for module in (radix, packed, retained)}
    for name in ('check_selective_raw.py', 'linear_belt.py', 'check_incremental_prefix_locator.py',
                 'check_known_gap_history.py'):
        path = Path(__file__).with_name(name).resolve()
        dependencies[str(path)] = sha256(path.read_bytes()).hexdigest()
    result = dict(counts=counts, fixtures=fixtures, dependencies=dependencies,
                  own_raw_replay=True, current_only_replay=True,
                  original_source_queries_after_reclamation=True,
                  certification_is_external_premise=True, certificate_signatures_implemented=False,
                  claims_fast_local_predecessor=False, claims_concrete_security=False,
                  claims_complete_sota=False, claims_novelty=False, performance_measurement=False)
    args.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(dict(counts=counts, automatic_collections=sum(f['automatic_collections'] for f in fixtures))))


if __name__ == '__main__':
    main()
