"""Original-cut lookups against immutable source rows and historical spent flags."""

from bisect import bisect_left
from dataclasses import dataclass
from hashlib import sha256

import check_selective_raw as raw
from banded_bitmap_archive import BandedArchive
from check_known_gap_history import History, KnownGapMap
from linear_belt import Store, verify_consistency
from live_row_bitmap import Archive, Bitmap, require


@dataclass(frozen=True)
class Checkpoint:
    context: bytes
    sequence: int
    raw_count: int
    events: int
    rows: int
    slots: int
    raw_root: bytes
    row_root: bytes
    flags: bytes

    def identity(self):
        counts = self.sequence, self.raw_count, self.events, self.rows, self.slots
        return sha256(b'ats/live-row/checkpoint/v1\0'+self.context+
                      b''.join(n.to_bytes(8, 'big') for n in counts)+
                      self.raw_root+self.row_root+self.flags).digest()


class Suite:
    def __init__(self, original, page_bits):
        require(__debug__, "the source model requires the existing raw and belt assertions")
        self.original = original
        capacity = 1 << (original.limit-1).bit_length()
        self.bitmap = Bitmap(raw.hash_bytes(original.source_ctx), capacity, page_bits)
        self.context = sha256(self.bitmap.prefix+b'original-source-v1').digest()
        self.genesis = Checkpoint(self.context, 0, 0, 0, 1, 1, original.raw.empty,
                                  original.rows.leaf(raw.canonical(raw.sentinel(original.source_ctx))),
                                  self.bitmap.empty[-1])

    def __getattr__(self, name):
        return getattr(self.original, name)

    def check(self, cp):
        require(type(cp) is Checkpoint and cp.context == self.context, "checkpoint profile")
        require(all(type(x) is int for x in (cp.sequence, cp.raw_count, cp.events, cp.rows, cp.slots)),
                "checkpoint count")
        require(0 <= cp.sequence < 2**64 and 0 <= cp.raw_count <= cp.events < self.limit and
                1 <= cp.slots <= cp.rows == cp.events+cp.slots <= self.limit, "checkpoint bounds")
        require(all(type(x) is bytes and len(x) == 32 for x in (cp.raw_root, cp.row_root, cp.flags)),
                "checkpoint digest")
        if cp.raw_count == 0:
            g = self.genesis
            require((cp.events, cp.slots, cp.raw_root, cp.row_root, cp.flags) ==
                    (0, 1, g.raw_root, g.row_root, g.flags), "genesis state")
        else:
            require(cp.sequence > 0 and cp.slots >= 2, "nonempty source")


class Producer(raw.Producer):
    def __init__(self, suite, mapper, locator=None, *, archive_bands=None):
        self.suite, self.mapper = suite, mapper
        self.raw, self.rows = Store(suite.raw, suite.limit), Store(suite.rows, suite.limit)
        self.current, self.postings = [raw.sentinel(suite.source_ctx)], [[]]
        self.locator = suite.make_locator(379) if locator is None else locator
        self.keys = KnownGapMap(256, suite.w)
        self.events, self.poisoned, self.pending = 0, False, None
        self.flags = (Archive(suite.bitmap) if archive_bands is None else
                      BandedArchive(suite.bitmap, archive_bands))
        self.versions, self.hints = [], []
        self.head = suite.genesis
        self.accepted = {self.head.identity(): self.head}
        self.assign(self.current[0])

    def assign(self, row):
        slot = row['slot']
        if slot == len(self.versions):
            self.versions.append([])
        else:
            prior = self.versions[slot][-1]
            self.flags.consume(prior)
            self.hints.append(prior)
        self.versions[slot].append(self.rows.append(raw.canonical(row)))

    def publish(self):
        require(not self.poisoned and self.head.sequence+1 < 2**64, "source state")
        cp = Checkpoint(self.suite.context, self.head.sequence+1, self.raw.count, self.events,
                        self.rows.count, len(self.versions), self.raw.manager.root,
                        self.rows.manager.root, self.flags.publish())
        self.suite.check(cp)
        require(len(self.hints) == cp.events, "one consumed row per event")
        self.head = cp
        self.accepted[cp.identity()] = cp
        return cp

    def original(self, cp):
        require(self.accepted.get(cp.identity()) == cp, "unknown original cut")

    def key_at(self, cp, key):
        self.original(cp)
        slot, pred, _ = History(self.keys.roots).find(cp.events, key)
        slot = slot if slot is not None else (0 if pred is None else pred)
        versions = self.versions[slot]
        end = bisect_left(versions, cp.rows)
        require(end > 0, "missing slot at historical cut")
        ordinal = versions[end-1]
        return self.row(ordinal), dict(row=self.row_proof(cp, ordinal), flags=self.flags.open(cp.flags, [ordinal]))

    def old_head(self, cp, key):
        row, proof = self.key_at(cp, key)
        present = row['key'] == key
        return (dict(selected=cp, key=proof), self.postings[row['slot']] if present else [],
                row['count'] if present else 0)

    def detach(self):
        require(not self.poisoned and self.raw.count == self.head.raw_count and
                self.rows.count == self.head.rows, "unpublished state")
        self.keys = self.keys.freeze()
        self.poisoned = True
        self.current = self.locator = None
        self.flags.detach()
        for store in (self.raw, self.rows):
            store.manager.peaks = store.manager.regions = store.manager.pairs = None


def event_row(suite, key, previous, existing, slot, position, raw_position, ordinal, raw_hash):
    count = previous['count']+1 if existing else 1
    prior_head = previous['head'] if existing else raw.empty_head(suite.source_ctx, key)
    event = dict(position=position, raw_position=raw_position, label_ordinal=ordinal,
                 tag=int(key != raw.MARKER), raw_hash=raw_hash)
    value = raw.event_value(suite.source_ctx, key, event, suite.w)
    return dict(context=suite.source_ctx, kind='event', slot=slot, key=key, next=previous['next'],
                count=count, last=position, event=event, value=value,
                head=raw.chain(suite.source_ctx, key, count, prior_head, position, value, suite.w))


class Reader(raw.Reader):
    def checkpoint(self, cp):
        self.suite.check(cp)
        self.certification.require(cp)

    def key(self, cp, key, proof):
        require(type(key) is int and 0 <= key < 2**256 and key != raw.MARKER, "application key")
        require(type(proof) is dict and set(proof) == {'row', 'flags'}, "key proof")
        row = self.row(cp, proof['row'])
        self.suite.bitmap.verify(cp.flags, cp.flags, [proof['row']['index']], proof['flags'], consume=False)
        if row['key'] == key:
            return row
        require((row['key'] is None or row['key'] < key) and
                (row['next'] is None or key < row['next']), "key outside the opened gap")
        return self.zero(key)

    def old_head(self, cp, key, proof):
        self.checkpoint(cp)
        require(type(proof) is dict and set(proof) == {'selected', 'key'} and proof['selected'] == cp,
                "wrong original cut")
        return self.key(cp, key, proof['key']), cp

    @raw.reject_errors
    def extension(self, old, new, proof):
        self.checkpoint(old)
        self.checkpoint(new)
        require(old.sequence <= new.sequence and (old.sequence < new.sequence or old == new), "cut order")
        chronological(self.suite, old, new, proof)
        return True


def chronological(suite, old, new, proof):
    require(old.raw_count <= new.raw_count and old.events <= new.events and old.slots <= new.slots,
            "prefix counts")
    if old.raw_count == new.raw_count:
        require(proof is None and (old.events, old.slots, old.row_root, old.raw_root, old.flags) ==
                (new.events, new.slots, new.row_root, new.raw_root, new.flags), "unequal empty extension")
        return
    require(old.events < new.events and old.rows < new.rows and type(proof) is dict and
            set(proof) == {'raw', 'rows'}, "chronological extension")
    verify_consistency(suite.raw, old.raw_count, old.raw_root, new.raw_count, new.raw_root, proof['raw'])
    verify_consistency(suite.rows, old.rows, old.row_root, new.rows, new.row_root, proof['rows'])
