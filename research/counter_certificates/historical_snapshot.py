"""Own-source ordinal journals for live, separately certified snapshots.

This diagnostic charges a private historical journal at every certifying role.
The registry models semantic attestation; it implements no signatures, durable
keys, or short-state audit. Auxiliary physical roots may be retired only when
the service promises original SOURCE cuts, not those auxiliary roots forever.
"""

import check_selective_raw as raw
import demand_snapshot as static
from check_known_gap_history import History


class OrdinalHistory:
    def __init__(self, word_bits):
        assert type(word_bits) is int and word_bits > 0
        self.limit = (1 << word_bits)-1
        self.rows, self.histories = 0, []
        self.reads = self.searches = self.appends = 0

    def assign(self, slot):
        assert type(slot) is int and 0 <= slot <= len(self.histories)
        assert self.rows < self.limit
        if slot == len(self.histories):
            self.histories.append([])
        self.histories[slot].append(self.rows)
        self.rows += 1
        self.appends += 1

    def at(self, values, index):
        self.reads += 1
        return values[index]

    def last_before(self, slot, rows):
        assert type(slot) is int and 0 <= slot < len(self.histories)
        assert type(rows) is int and 1 <= rows <= self.rows
        values = self.histories[slot]
        assert self.at(values, 0) < rows
        self.searches += 1
        lo, hi = 0, 1
        # Start at the beginning: future growth must not determine this cost.
        while hi < len(values) and self.at(values, hi) < rows:
            lo, hi = hi, 2*hi
        hi = min(hi, len(values))
        while lo+1 < hi:
            mid = (lo+hi)//2
            if self.at(values, mid) < rows:
                lo = mid
            else:
                hi = mid
        return self.at(values, lo)

    def project(self, rows, slots):
        assert type(rows) is int and 1 <= rows <= self.rows
        assert type(slots) is int and 1 <= slots <= len(self.histories)
        # Slot creation is monotone. The prefix must use exactly this many.
        assert self.at(self.histories[slots-1], 0) < rows
        if slots < len(self.histories):
            assert self.at(self.histories[slots], 0) >= rows
        return tuple(self.last_before(slot, rows) for slot in range(slots))


class ReplaySuite(static.ReplaySuite):
    def make_replay_index(self):
        return OrdinalHistory(self.w)


class OwnHistory:
    """Journal only assignments derived locally from the actual raw stream."""
    def __init__(self, suite, mapper, seed=0):
        self.suite = suite
        self.replay = raw.Replay(ReplaySuite(suite, seed), mapper)
        self.journal = self.replay.index
        self.bindings = {}
        self.closed = False
        self.ingested = self.builds = self.vector_entries = 0

    def append(self, record):
        assert not self.closed
        self.replay.append(record)
        self.ingested += 1

    def pin(self, cp):
        assert not self.closed and not self.replay.poisoned
        b, r = static.Binding.at(self.suite, cp), self.replay
        assert (r.raw.count, r.events, r.rows.count, len(r.current),
                r.raw.root, r.rows.root) == (
                    b.raw_count, b.events, b.rows, b.slots, b.raw_root, b.row_root)
        assert self.journal.rows == b.rows and len(self.journal.histories) == b.slots
        assert self.bindings.get(b.original, b) == b
        self.bindings[b.original] = b

    def finish(self, cp):
        assert self.closed or not self.replay.poisoned
        binding = static.Binding.at(self.suite, cp)
        assert self.bindings[binding.original] == binding
        ordinals = self.journal.project(binding.rows, binding.slots)
        result = static.Vector(binding, ordinals)
        self.builds += 1
        self.vector_entries += binding.slots
        return result

    def close(self):
        assert not self.closed and not self.replay.poisoned
        self.replay = None
        self.closed = True


class Certification(static.Certification):
    def attest(self, cp, candidate, histories):
        self.originals.require(cp)
        assert type(candidate) is static.Descriptor
        assert candidate.binding == static.Binding.at(self.suite, cp)
        assert len(histories) >= self.suite.config['quorum']
        assert len({id(h) for h in histories}) == len(histories)
        assert all(type(h) is OwnHistory and h.suite.ctx == self.suite.ctx for h in histories)
        for history in histories:
            assert history.finish(cp).descriptor == candidate
        self.accepted.add(candidate.identity)
        self.builds += 1


class BandVectors:
    """Latest built anchor per band; selection never uses unbuilt future cuts."""
    def __init__(self, suite, certification):
        self.suite, self.certification = suite, certification
        self.bands, self.vectors = {}, {}
        self.installs = self.retirements = 0

    def band(self, cp):
        return (('exact', cp.identity(self.suite.p))
                if cp.rows < self.suite.selective['freeze'] else
                ('band', cp.rows.bit_length()-1))

    def install(self, cp, vector):
        assert type(vector) is static.Vector
        self.certification.require(cp, vector.descriptor)
        band, identity = self.band(cp), cp.identity(self.suite.p)
        previous = self.bands.get(band)
        assert previous is None or previous.rows <= cp.rows
        if previous is not None and previous.identity(self.suite.p) != identity:
            del self.vectors[previous.identity(self.suite.p)]
            self.retirements += 1
        self.bands[band], self.vectors[identity] = cp, vector
        self.installs += 1

    def selected(self, cp):
        self.certification.originals.require(cp)
        selected = self.bands[self.band(cp)]
        if selected.rows < cp.rows:
            raise KeyError('this source cut has no available materialized anchor')
        return selected

    @property
    def entries(self):
        return sum(vector.binding.slots for vector in self.vectors.values())


class View(static.View):
    def __init__(self, producer, catalog):
        self.suite, self.raw, self.rows = producer.suite, producer.raw, producer.rows
        # Share append-only source archives; do not copy all old roots per query.
        self.keys = History(producer.keys.roots)
        self.postings, self.accepted = producer.postings, producer.accepted
        self.catalog, self.vectors = catalog, catalog.vectors

    def selected(self, cp):
        self.original(cp)
        selected = self.catalog.selected(cp)
        self.original(selected)
        return selected
