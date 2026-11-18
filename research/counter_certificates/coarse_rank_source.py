"""Independent raw-source replay and certified original-cut coarse rank proofs."""

from copy import deepcopy
from dataclasses import dataclass

import check_selective_raw as raw
from check_known_gap_history import History, KnownGapMap
from coarse_rank_catalog import digest, number
from coarse_rank_streaming import StreamingTape, WordSpool
from coarse_rank_summaries import SummaryProfile, SummaryTape, StreamingSummaryTape, read as read_summary
from coarse_rank_tape import Pin, Profile, Tape, read
import finite_delegation_certificates as finite
from linear_belt import Store, verify_consistency
import source_checkpoint_certificates as certs
from word_trie_locator import WordTrie


class Suite:
    rank_type = Profile

    def __init__(self, original, digit_bits=3, group=4, lanes=2, chunk_words=2, table_cells=None):
        self.original = original
        self.rank = self.rank_type(raw.hash_bytes(original.source_ctx), original.w, digit_bits,
                                   group, lanes, chunk_words, table_cells)
        self.ctx = self.rank.context.hex()
        self.selective = dict(original.selective, freeze=original.limit+1)

    def __getattr__(self, name):
        return getattr(self.original, name)

    def make_replay_index(self):
        return Tape(self.rank, retain=False)

    def make_serving_index(self):
        return Tape(self.rank)

    def read_slot(self, pin, slot, proof):
        return read(self.rank, pin, slot, proof)

    def present_slot(self, pin, slot, proof):
        return proof

    def index_extension(self, index, old, new):
        return index.store.consistency(old.items, new.items)

    def verify_index_extension(self, old, new, proof):
        verify_consistency(self.rank.domain, old.items, old.root, new.items, new.root, proof)

    def make_locator(self, seed):
        return WordTrie(256, seed, self.w)


class StreamingSuite(Suite):
    def make_replay_index(self):
        return StreamingTape(self.rank, WordSpool())


class SummarySuite(Suite):
    rank_type = SummaryProfile

    def make_serving_index(self):
        return SummaryTape(self.rank)

    def make_replay_index(self):
        return StreamingSummaryTape(self.rank, WordSpool())

    def read_slot(self, pin, slot, proof):
        return read_summary(self.rank, pin, slot, proof)


@dataclass(frozen=True)
class Snapshot:
    context: str
    sequence: int
    raw_count: int
    events: int
    raw_root: bytes
    row_root: bytes
    index: Pin

    @property
    def rows(self):
        return self.index.rows

    @property
    def slots(self):
        return self.index.slots

    def identity(self):
        fields = self.sequence, self.raw_count, self.events, self.rows, self.slots, self.index.items
        return digest(b'ats/coarse-rank/source-checkpoint/v1\0'+raw.hash_bytes(self.context)+
                      b''.join(map(number, fields))+self.raw_root+self.row_root+self.index.root)


def snapshot(suite, sequence, raw_manager, row_manager, events, pin):
    assert row_manager.count == pin.rows == events+pin.slots
    return Snapshot(suite.ctx, sequence, raw_manager.count, events, raw_manager.root, row_manager.root, pin)


class Producer(raw.Producer):
    def __init__(self, suite, mapper):
        self.suite, self.mapper, self.sequence = suite, mapper, 0
        self.raw, self.rows = Store(suite.raw, suite.limit), Store(suite.rows, suite.limit)
        self.current, self.postings = [raw.sentinel(suite.source_ctx)], [[]]
        self.locator, self.keys = suite.make_locator(379), KnownGapMap(256, suite.w)
        self.events, self.poisoned, self.pending = 0, False, None
        self.accepted, self.index = {}, suite.make_serving_index()
        self.assign(self.current[0])

    def assign(self, row):
        self.rows.append(raw.canonical(row))
        self.index.append(row['slot'])

    def prepare(self):
        assert not self.poisoned and self.pending is None and self.sequence+1 < 1 << 64
        self.pending = snapshot(self.suite, self.sequence+1, self.raw.manager, self.rows.manager,
                                self.events, self.index.pin())
        return self.pending

    def accept(self, cp, certification):
        assert not self.poisoned and cp == self.pending
        certification.require(cp)
        self.accepted[cp.identity()] = cp
        self.sequence, self.pending = cp.sequence, None

    def original(self, cp):
        assert self.accepted[cp.identity()] == cp

    def selected(self, cp):
        self.original(cp)
        return cp

    def key_at(self, cp, key):
        self.original(cp)
        slot, pred, _ = History(self.keys.roots).find(cp.events, key)
        if slot is None:
            slot = 0 if pred is None else pred
        proof = self.index.prove(cp.index, slot)
        ordinal = proof.posting.entry.fields[0]
        return self.row(ordinal), dict(slot=slot, index=self.suite.present_slot(cp.index, slot, proof),
                                       row=self.row_proof(cp, ordinal))

    def extension(self, old, new):
        proof = super().extension(old, new)
        if proof is not None:
            proof['tape'] = self.suite.index_extension(self.index, old.index, new.index)
        return proof

    def detach(self):
        self.index.detach()
        self.keys.root = self.current = self.locator = None
        self.poisoned = True
        for store in (self.raw, self.rows):
            store.manager.peaks = store.manager.regions = store.manager.pairs = None


class Auditor(raw.Replay):
    def __init__(self, suite, mapper):
        self.sequence, self.pending = 0, None
        super().__init__(suite, mapper)

    def install(self, row):
        self.rows.append_leaf(self.suite.rows.leaf(raw.canonical(row)))
        self.index.append(row['slot'])

    def append(self, blob):
        assert self.pending is None
        super().append(blob)

    def prepare(self):
        assert not self.poisoned and self.pending is None and self.sequence+1 < 1 << 64
        self.pending = snapshot(self.suite, self.sequence+1, self.raw, self.rows, self.events, self.index.pin())
        return self.pending

    def accepts(self, cp):
        return not self.poisoned and type(cp) is Snapshot and cp == self.pending

    def finish(self, cp):
        assert self.accepts(cp)
        self.sequence, self.pending = cp.sequence, None


class Reader(raw.Reader):
    def checkpoint(self, cp):
        s = self.suite
        assert type(cp) is Snapshot and cp.context == s.ctx and type(cp.index) is Pin
        assert all(type(x) is int for x in (cp.sequence, cp.raw_count, cp.events, cp.rows, cp.slots, cp.index.items))
        assert 1 <= cp.sequence < 1 << 64 and 0 <= cp.raw_count <= cp.events < s.limit
        assert 1 <= cp.slots <= cp.rows <= s.limit and cp.rows == cp.events+cp.slots
        assert cp.rows <= cp.index.items <= s.rank.tape_limit
        assert all(type(x) is bytes and len(x) == 32 for x in (cp.raw_root, cp.row_root, cp.index.root))
        if not cp.raw_count:
            assert cp.events == 0 and cp.slots == cp.rows == 1 and cp.raw_root == s.raw.empty
            assert cp.row_root == s.rows.leaf(raw.canonical(raw.sentinel(s.source_ctx)))
        else:
            assert cp.slots >= 2
        self.certification.require(cp)

    def key(self, cp, key, proof):
        assert type(key) is int and 0 <= key < 1 << 256 and key != raw.MARKER
        assert type(proof) is dict and set(proof) == {'slot', 'index', 'row'}
        ordinal = self.suite.read_slot(cp.index, proof['slot'], proof['index'])
        assert proof['row']['index'] == ordinal
        row = self.row(cp, proof['row'])
        assert row['slot'] == proof['slot']
        if row['key'] == key:
            return row
        assert row['key'] is None or row['key'] < key
        assert row['next'] is None or key < row['next']
        return self.zero(key)

    @raw.reject_errors
    def extension(self, old, new, proof):
        self.checkpoint(old)
        self.checkpoint(new)
        assert old.sequence <= new.sequence and (old.sequence < new.sequence or old == new)
        assert old.raw_count <= new.raw_count and old.events <= new.events and old.slots <= new.slots
        if old.raw_count == new.raw_count:
            assert (old.events, old.raw_root, old.row_root, old.index) == (
                new.events, new.raw_root, new.row_root, new.index)
            assert proof is None
        else:
            assert old.events < new.events and old.rows < new.rows and old.index.items < new.index.items
            assert type(proof) is dict and set(proof) == {'raw', 'rows', 'tape'}
            verify_consistency(self.suite.raw, old.raw_count, old.raw_root, new.raw_count, new.raw_root, proof['raw'])
            verify_consistency(self.suite.rows, old.rows, old.row_root, new.rows, new.row_root, proof['rows'])
            self.suite.verify_index_extension(old.index, new.index, proof['tape'])
        return True


class Roster(certs.Roster):
    checkpoint_type = Snapshot


class OwnSourceIssuer(certs.OwnSourceIssuer):
    roster_type = Roster

    def __init__(self, role, identity, capacity=256):
        if type(role) is not Auditor or type(identity) is not bytes or not identity:
            raise ValueError('rank source role')
        self.role = role
        self.signer = finite.Issuer(certs.context(role.suite), identity.hex(), capacity)
        self.pin, self.roster = deepcopy(self.signer.pin), None
