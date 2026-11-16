"""Complete raw-source semantics over conventional temporal slot forests.

Own-source full-state replay, finite public certificates and geometric anchors.
This deliberately charges replay maps; it is not a small-state auditor or the
published BUD protocol. All individual raw/row histories remain immutable.
"""

from copy import deepcopy
from dataclasses import dataclass
from hashlib import sha256

import check_selective_raw as raw
from check_known_gap_history import History, KnownGapMap
from demand_snapshot import LastRows
import finite_delegation_certificates as finite
from linear_belt import Store, verify_consistency
import source_checkpoint_certificates as certificates
import temporal_slot_forest as forest
from word_trie_locator import WordTrie


class Suite:
    def __init__(self, original, base=2):
        assert type(base) is int and 2 <= base <= 16
        self.original = original
        self.ctx = sha256(b'ats/temporal-slot-source/v1\0'+raw.hash_bytes(original.source_ctx)+
                          forest.encoded([base, original.w, 'geometric-source-anchors'])).hexdigest()
        self.temporal = forest.Profile(raw.hash_bytes(self.ctx), base, original.w)
        # Every row-mass band, including repeated genesis publications, may
        # use its last accepted source anchor. This is bound by the new domain.
        self.selective = dict(original.selective, freeze=0)

    def __getattr__(self, name):
        return getattr(self.original, name)

    def make_replay_index(self):
        return LastRows()

    def make_locator(self, seed):
        return WordTrie(256, seed, self.w)


@dataclass(frozen=True)
class Snapshot:
    context: str
    raw_count: int
    events: int
    raw_root: bytes
    row_root: bytes
    index: forest.Pin

    @property
    def rows(self):
        return self.index.rows

    @property
    def slots(self):
        return self.index.slots

    def identity(self, unused_profile=None):
        return sha256(b'ats/temporal-slot-source-checkpoint/v1\0'+forest.encoded([
            self.context, self.raw_count, self.events, self.raw_root.hex(), self.row_root.hex(),
            self.index.epochs, self.rows, self.slots, self.index.root.hex()])).digest()


def snapshot(suite, raw_manager, row_manager, events, pin):
    assert row_manager.count == pin.rows == events+pin.slots
    return Snapshot(suite.ctx, raw_manager.count, events, raw_manager.root, row_manager.root, pin)


class Producer(raw.Producer):
    def __init__(self, suite, mapper):
        self.suite, self.mapper = suite, mapper
        self.raw, self.rows = Store(suite.raw, suite.limit), Store(suite.rows, suite.limit)
        self.current, self.postings = [raw.sentinel(suite.source_ctx)], [[]]
        self.locator, self.keys = WordTrie(256, 379, suite.w), KnownGapMap(256, suite.w)
        self.events, self.poisoned, self.pending = 0, False, None
        self.accepted, self.roots, self.anchors, self.dirty = {}, {}, {}, {}
        self.forest = forest.Forest(suite.temporal)
        self.retired = 0
        self.assign(self.current[0])

    def assign(self, row):
        ordinal = self.rows.count
        self.rows.append(raw.canonical(row))
        self.dirty[row['slot']] = ordinal

    def prepare(self):
        assert not self.poisoned and self.pending is None
        try:
            current = self.forest.publish(tuple(sorted(self.dirty.items())), self.rows.count, len(self.current))
            self.pending = snapshot(self.suite, self.raw.manager, self.rows.manager, self.events, current.pin)
            self.dirty.clear()
            self.roots[self.pending.identity()] = current
            return self.pending
        except Exception:
            self.poisoned = True
            raise

    def accept(self, cp, certification):
        assert not self.poisoned and cp == self.pending
        certification.require(cp)
        self.accepted[cp.identity()] = cp
        band = cp.rows.bit_length()-1
        previous = self.anchors.get(band)
        self.anchors[band] = cp
        if previous is not None:
            del self.roots[previous.identity()]
            self.retired += 1
        self.pending = None

    def original(self, cp):
        assert self.accepted[cp.identity()] == cp

    def selected(self, cp):
        self.original(cp)
        selected = self.anchors[cp.rows.bit_length()-1]
        assert cp.rows <= selected.rows < 2*cp.rows
        return selected

    def key_at(self, cp, key):
        self.original(cp)
        slot, pred, _ = History(self.keys.roots).find(cp.events, key)
        slot = slot if slot is not None else (0 if pred is None else pred)
        proof = forest.prove(self.roots[cp.identity()], slot)
        ordinal = forest.read(self.suite.temporal, cp.index, slot, proof)
        return self.row(ordinal), dict(slot=slot, index=proof, row=self.row_proof(cp, ordinal))

    def retained_accounting(self):
        # Diagnostic only. Production operations do not enumerate this set.
        runs = {id(run): run for snap in self.roots.values() for run in snap.runs}
        runs.update({id(run): run for run in self.forest.frontier})
        assert set(runs) == set(self.forest.maps)
        expected = {cp.identity() for cp in self.anchors.values()}
        if self.pending is not None:
            expected.add(self.pending.identity())
        assert set(self.roots) == expected
        for snap in self.roots.values():
            assert sum(run.descriptor.size for run in snap.runs) <= snap.pin.rows
        total = sum(run.descriptor.size for run in runs.values())
        mass = sum(cp.rows for cp in self.anchors.values())
        assert total <= mass+self.forest.rows
        return dict(live_maps=len(runs), map_entries=total,
            map_hash_cells=sum(len(run.store.manager.archive) for run in runs.values()),
            encoded_pair_bytes=sum(sum(map(len, run.store.items)) for run in runs.values()),
            retained_source_anchors=len(self.anchors), original_checkpoint_metadata=len(self.accepted),
            anchor_row_mass=mass, retired_physical_forests=self.retired,
            created_maps=self.forest.work['created_maps'], created_entries=self.forest.work['created_map_entries'],
            current_forest_entries=sum(run.descriptor.size for run in self.forest.frontier))

    def detach(self):
        self.forest.detach()
        self.current = self.locator = self.dirty = None
        self.keys.root = None
        self.poisoned = True
        for store in (self.raw, self.rows):
            store.manager.peaks = store.manager.regions = store.manager.pairs = None


class Auditor(raw.Replay):
    """Own raw bytes and schedule only; no producer row or root input."""

    def __init__(self, suite, mapper):
        self.dirty, self.pending = {}, None
        self.forest = forest.Forest(suite.temporal)
        super().__init__(suite, mapper)

    def install(self, row):
        ordinal = self.rows.count
        self.rows.append_leaf(self.suite.rows.leaf(raw.canonical(row)))
        self.index.assign(row['slot'])
        self.dirty[row['slot']] = ordinal

    def append(self, blob):
        assert self.pending is None
        super().append(blob)

    def prepare(self):
        assert not self.poisoned and self.pending is None
        try:
            current = self.forest.publish(tuple(sorted(self.dirty.items())), self.rows.count, len(self.current))
            self.pending = snapshot(self.suite, self.raw, self.rows, self.events, current.pin)
            self.dirty.clear()
            return self.pending
        except Exception:
            self.poisoned = True
            raise

    def accepts(self, cp):
        return not self.poisoned and type(cp) is Snapshot and cp == self.pending

    def finish(self, cp):
        assert self.accepts(cp)
        self.pending = None


class Reader(raw.Reader):
    def checkpoint(self, cp):
        s = self.suite
        assert type(cp) is Snapshot and cp.context == s.ctx and type(cp.index) is forest.Pin
        assert all(type(x) is int for x in (cp.raw_count, cp.events, cp.rows, cp.slots, cp.index.epochs))
        assert 0 <= cp.raw_count <= cp.events < s.limit
        assert 1 <= cp.slots <= cp.rows <= s.limit and cp.rows == cp.events+cp.slots
        assert 1 <= cp.index.epochs <= s.temporal.limit
        assert all(type(x) is bytes and len(x) == 32 for x in (cp.raw_root, cp.row_root, cp.index.root))
        if cp.raw_count == 0:
            assert cp.events == 0 and cp.slots == cp.rows == 1 and cp.raw_root == s.raw.empty
            assert cp.row_root == s.rows.leaf(raw.canonical(raw.sentinel(s.source_ctx)))
        else:
            assert cp.slots >= 2
        self.certification.require(cp)

    def key(self, cp, key, proof):
        assert type(key) is int and 0 <= key < 1 << 256 and key != raw.MARKER
        assert set(proof) == {'slot', 'index', 'row'}
        assert type(proof['slot']) is int and 0 <= proof['slot'] < cp.slots
        ordinal = forest.read(self.suite.temporal, cp.index, proof['slot'], proof['index'])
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
        self.checkpoint(old); self.checkpoint(new)
        assert old.index.epochs <= new.index.epochs
        assert old.raw_count <= new.raw_count and old.events <= new.events and old.slots <= new.slots
        if old.raw_count == new.raw_count:
            # Empty publications can change the temporal forest while both
            # independently certified original source prefixes stay identical.
            assert (old.events, old.rows, old.slots, old.raw_root, old.row_root) == (
                new.events, new.rows, new.slots, new.raw_root, new.row_root)
            assert proof is None
        else:
            assert old.events < new.events and old.rows < new.rows and set(proof) == {'raw', 'rows'}
            verify_consistency(self.suite.raw, old.raw_count, old.raw_root, new.raw_count, new.raw_root, proof['raw'])
            verify_consistency(self.suite.rows, old.rows, old.row_root, new.rows, new.row_root, proof['rows'])
        return True


class Roster(certificates.Roster):
    checkpoint_type = Snapshot


class OwnSourceIssuer(certificates.OwnSourceIssuer):
    roster_type = Roster

    def __init__(self, role, identity, capacity=256):
        if type(role) is not Auditor or type(identity) is not bytes or not identity:
            raise ValueError('temporal own-source role')
        self.role = role
        self.signer = finite.Issuer(certificates.context(role.suite), identity.hex(), capacity)
        self.pin, self.roster = deepcopy(self.signer.pin), None
