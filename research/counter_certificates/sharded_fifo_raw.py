"""Own-source audit with private current-row roots and a public ordinal FIFO.

The private helper is standard authenticated storage. Public original-source
queries retain the ordinary FIFO/RowLog proof format. Diagnostic only.
"""

from collections import Counter
from dataclasses import dataclass, replace
from hashlib import sha256
import json

import cached_fifo_raw as ordinary
import check_selective_raw as raw
import current_row_shards as shards
import fifo_buffer_archive as fifo
import fifo_transition as transition
from check_known_gap_history import KnownGapMap
from linear_belt import Manager, Store
from word_trie_locator import WordTrie


class Suite(ordinary.Suite):
    def __init__(self, source, profile, cut):
        # The public context is independent of this private helper's cutoff.
        assert type(profile) is fifo.Profile and profile.bits >= source.w
        self.original, self.fifo = source, profile
        self.ctx = sha256(b'ats-cached-fifo-raw/v1\0'+raw.hash_bytes(source.source_ctx)+
                          profile.context).hexdigest()
        self.shards = shards.Profile(raw.hash_bytes(source.source_ctx), cut, source.w, profile.digest_bytes)


@dataclass(frozen=True)
class Step:
    old: object
    helper: shards.Path
    update: object


class Producer(ordinary.Producer):
    def __init__(self, suite, mapper):
        self.suite, self.mapper = suite, mapper
        self.raw, self.rows = Store(suite.raw, suite.limit), Store(suite.rows, suite.limit)
        self.current, self.postings = [raw.sentinel(suite.source_ctx)], [[]]
        self.locator, self.keys = WordTrie(256, 379, suite.w), KnownGapMap(256, suite.w)
        self.events, self.poisoned, self.pending, self.retention = 0, False, None, None
        self.accepted, self.roots, self.bindings, self.packets = {}, {}, [], []
        self.index, self.helper = transition.Writer(suite.fifo), shards.Provider(suite.shards)
        self.assign(self.current[0])

    def assign(self, row):
        old = None
        if row['kind'] == 'event':
            if row['slot'] < self.index.slots:
                selected = row['slot']
            else:
                found = self.locator.locate(row['key'])
                selected = 0 if found.pred is None else found.pred.value.slot
            old = self.helper.open(selected)
            assert (old.ordinal, old.payload) == self.bindings[selected]
        ordinal, payload = self.rows.count, raw.canonical(row)
        self.rows.append(payload)
        helper = self.helper.assign(row['slot'], payload)
        update = self.index_update(row['slot'])
        if row['slot'] == len(self.bindings):
            self.bindings.append((ordinal, payload))
        else:
            self.bindings[row['slot']] = ordinal, payload
        if row['kind'] != 'genesis':
            self.packets.append(Step(old, helper, update))

    def index_update(self, slot):
        return self.index.append_proven(slot)

    def detach(self):
        self.index.detach()
        self.helper.roots = None
        self.index = self.helper = self.current = self.locator = self.bindings = None
        self.keys.root = None
        for store in (self.raw, self.rows):
            store.manager.peaks = store.manager.regions = store.manager.pairs = None


class InjectedFailure(RuntimeError):
    pass


class Auditor(ordinary.Auditor):
    def __init__(self, suite, mapper):
        self.suite, self.mapper = suite, mapper
        self.index, self.helper = transition.Verifier(suite.fifo), shards.Auditor(suite.shards)
        self.raw, self.rows = Manager(suite.raw, False, suite.limit), Manager(suite.rows, False, suite.limit)
        self.events, self.pending, self.poisoned, self.stats = 0, None, False, Counter()
        payload = raw.canonical(raw.sentinel(suite.source_ctx))
        genesis = transition.Writer(suite.fifo).append_proven(0)
        path = shards.Provider(suite.shards).assign(0, payload)
        assert self.index.advance(0, genesis) and self.helper.advance(0, payload, path)
        self.rows.append_leaf(suite.rows.leaf(payload))

    def old_row(self, opening):
        assert type(opening) is shards.Opening
        payload = self.helper.read(opening)
        assert type(payload) is bytes
        row = json.loads(payload)
        assert type(row) is dict and raw.canonical(row) == payload
        assert set(row) == {'context', 'kind', 'slot', 'key', 'next', 'count', 'head', 'last', 'value', 'event'}
        assert row['slot'] == opening.slot and row['context'] == self.suite.source_ctx
        return row

    def advance(self, packet, fault=None):
        plan, helper_done, index_done, commit_started = None, False, False, False
        old_pin, old_accepted, work = self.index.pin, self.index.accepted, Counter()
        try:
            assert fault in (None, 'helper_root', 'after_helper', 'after_index')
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
            assert self.rows.count == self.index.pin.rows == self.helper.rows
            assert self.index.pin.slots == self.helper.slots
            payload = raw.canonical(row)
            plan = self.helper.prepare(row['slot'], payload, packet.helper)
            assert type(packet.update) in (transition.Update, transition.StreamUpdate)
            assert packet.update.before == old_pin
            compute = (transition.compute_stream if type(packet.update) is transition.StreamUpdate
                       else transition.compute)
            result = compute(old_pin, row['slot'], packet.update.frames, work)
            assert result == packet.update.after
            assert (result.rows, result.slots) == (plan.rows+1, plan.slots+int(plan.slot == plan.slots))
            # Both new roots are now independently computed. The only trusted
            # replacements are one helper root and one public pin.
            commit_started = True
            self.helper.commit(plan, fail_after_root=fault == 'helper_root')
            helper_done = True
            if fault == 'after_helper':
                raise InjectedFailure('before public pin installation')
            self.index.pin, self.index.accepted = result, old_accepted+1
            index_done = True
            if fault == 'after_index':
                raise InjectedFailure('after public pin installation')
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
                assert self.rows.count == self.events+self.index.pin.slots
            return True
        except (InjectedFailure, shards.InjectedFailure):
            if index_done:
                self.index.pin, self.index.accepted = old_pin, old_accepted
            if helper_done:
                self.helper.rollback(plan)
            self.stats['commit_fault_rollbacks'] += 1
            return False
        except Exception:
            if commit_started:
                self.poisoned = True
            self.stats['rejected_packets'] += 1
            return False
        finally:
            peak = work.pop('max_live_receives', 0)
            self.index.work.update(work)
            self.index.work['max_live_receives'] = max(self.index.work['max_live_receives'], peak)


Reader = ordinary.Reader
