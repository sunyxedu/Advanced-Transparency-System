"""Own-source certified static row vectors for exact original checkpoints.

Diagnostic adapter: the registry models an available honest semantic quorum,
not signatures or durable signing state. It permits a newly certified physical
index for the SAME old source prefix; it is not an original-index-root proof.
Replay, rebuild stalls, extra archives and certificate deliveries must be paid.
"""

from dataclasses import dataclass
from hashlib import sha256

import check_selective_raw as raw
from check_known_gap_history import History
from linear_belt import Domains, Store, verify_inclusion
from word_trie_locator import WordTrie


@dataclass(frozen=True)
class Binding:
    original: bytes
    source_context: str
    raw_count: int
    events: int
    rows: int
    slots: int
    raw_root: bytes
    row_root: bytes
    word_bits: int

    @classmethod
    def at(cls, suite, cp):
        raw.Reader(suite, None).checkpoint(cp)
        return cls(cp.identity(suite.p), suite.source_ctx, cp.raw_count,
                   cp.events, cp.rows, cp.slots, cp.raw_root, cp.row_root, suite.w)

    @property
    def context(self):
        fields = (self.original.hex(), self.source_context, self.raw_count,
                  self.events, self.rows, self.slots, self.raw_root.hex(),
                  self.row_root.hex(), self.word_bits)
        return sha256(b'ats/demand-row-vector/mmb/v1\0'+raw.canonical(fields)).hexdigest()

    def payload(self, ordinal):
        assert type(ordinal) is int and 0 <= ordinal < self.rows < 1 << self.word_bits
        return ordinal.to_bytes((self.word_bits+7)//8, 'big')


@dataclass(frozen=True)
class Descriptor:
    binding: Binding
    root: bytes

    @property
    def identity(self):
        assert type(self.root) is bytes and len(self.root) == 32
        return sha256(b'ats/demand-row-attestation/v1\0'+
                      bytes.fromhex(self.binding.context)+self.root).digest()


@dataclass(frozen=True)
class Opening:
    descriptor: Descriptor
    ordinal: int
    siblings: tuple


class Vector:
    def __init__(self, binding, ordinals):
        assert type(binding) is Binding and len(ordinals) == binding.slots
        self.binding = binding
        self.store = Store(Domains(binding.context, 'static-index'),
                           (1 << binding.word_bits)-1)
        for ordinal in ordinals:
            self.store.append(binding.payload(ordinal))
        self.descriptor = Descriptor(binding, self.store.root())

    def open(self, slot):
        assert type(slot) is int and 0 <= slot < self.binding.slots
        ordinal = int.from_bytes(self.store.items[slot], 'big')
        return Opening(self.descriptor, ordinal,
                       tuple(self.store.inclusion(slot, self.binding.slots)))

    def detach(self):
        self.store.manager.peaks = self.store.manager.regions = self.store.manager.pairs = None


class LastRows:
    """Only the replay's current slot-to-row array, with no dynamic index."""
    def __init__(self):
        self.rows, self.last = 0, []

    def assign(self, slot):
        assert type(slot) is int and 0 <= slot <= len(self.last)
        if slot == len(self.last):
            self.last.append(self.rows)
        else:
            self.last[slot] = self.rows
        self.rows += 1


class ReplaySuite:
    def __init__(self, original, seed):
        self.original, self.seed = original, seed

    def __getattr__(self, name):
        return getattr(self.original, name)

    def make_replay_index(self):
        return LastRows()

    def make_locator(self, seed):
        return WordTrie(256, seed+self.seed, self.w)


class OwnReplay:
    """Consumes raw bytes only; finish compares the exact old source tuple."""
    def __init__(self, suite, mapper, seed=0):
        self.suite = suite
        self.replay = raw.Replay(ReplaySuite(suite, seed), mapper)

    def append(self, record):
        self.replay.append(record)

    def finish(self, cp):
        b, r = Binding.at(self.suite, cp), self.replay
        assert not r.poisoned
        assert (r.raw.count, r.events, r.rows.count, len(r.current),
                r.raw.root, r.rows.root) == (
                    b.raw_count, b.events, b.rows, b.slots, b.raw_root, b.row_root)
        assert r.index.rows == b.rows and len(r.index.last) == b.slots
        return Vector(b, r.index.last)


class Certification:
    """External semantic attestation premise, separate from original pins."""
    def __init__(self, suite, originals):
        self.suite, self.originals = suite, originals
        self.accepted, self.checks, self.builds = set(), 0, 0

    def attest(self, cp, candidate, replayers):
        self.originals.require(cp)
        assert type(candidate) is Descriptor and candidate.binding == Binding.at(self.suite, cp)
        assert len(replayers) >= self.suite.config['quorum']
        assert len({id(r) for r in replayers}) == len(replayers)
        assert all(type(r) is OwnReplay and r.suite.ctx == self.suite.ctx for r in replayers)
        for replay in replayers:
            assert replay.finish(cp).descriptor == candidate
        self.accepted.add(candidate.identity)
        self.builds += 1

    def require(self, cp, descriptor):
        self.originals.require(cp)
        assert type(descriptor) is Descriptor and descriptor.binding == Binding.at(self.suite, cp)
        assert descriptor.identity in self.accepted
        self.checks += 1


def verify(suite, certification, cp, slot, opening):
    assert type(opening) is Opening and type(opening.siblings) is tuple
    certification.require(cp, opening.descriptor)
    b = opening.descriptor.binding
    assert type(slot) is int and 0 <= slot < b.slots
    verify_inclusion(Domains(b.context, 'static-index'), b.payload(opening.ordinal),
                     slot, b.slots, opening.descriptor.root, opening.siblings)
    return opening.ordinal


class View(raw.Producer):
    """Read-only source/proof archive view; never queries its dynamic index."""
    def __init__(self, producer, vectors, anchors=None):
        self.suite, self.raw, self.rows = producer.suite, producer.raw, producer.rows
        self.keys = History(tuple(producer.keys.roots))
        self.postings, self.accepted = producer.postings, dict(producer.accepted)
        self.vectors = dict(vectors)
        self.anchors = {} if anchors is None else dict(anchors)

    def selected(self, cp):
        self.original(cp)
        selected = self.anchors.get(cp.identity(self.suite.p), cp)
        self.original(selected)
        return selected

    def key_at(self, cp, key):
        slot, pred, _ = History(self.keys.roots).find(cp.events, key)
        slot = slot if slot is not None else (0 if pred is None else pred)
        opening = self.vectors[cp.identity(self.suite.p)].open(slot)
        return self.row(opening.ordinal), dict(
            slot=slot, index=opening, row=self.row_proof(cp, opening.ordinal))


class Reader(raw.Reader):
    def __init__(self, suite, originals, snapshots):
        super().__init__(suite, originals)
        self.snapshots = snapshots

    def key(self, cp, key, proof):
        assert type(key) is int and 0 <= key < 1 << 256 and key != raw.MARKER
        assert set(proof) == {'slot', 'index', 'row'}
        ordinal = verify(self.suite, self.snapshots, cp, proof['slot'], proof['index'])
        assert proof['row']['index'] == ordinal
        row = self.row(cp, proof['row'])
        assert row['slot'] == proof['slot']
        if row['key'] == key:
            return row
        assert row['key'] is None or row['key'] < key
        assert row['next'] is None or key < row['next']
        return self.zero(key)
