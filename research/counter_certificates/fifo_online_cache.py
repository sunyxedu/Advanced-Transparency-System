"""Trusted, size-bounded exact-version cache for FIFO single-query proofs.

Pins already have semantic certification. This diagnostic models one reliable,
serialized session and a separately charged server mirror, not a network stack.
Logical word sizes and work counters are not Python memory/timing measurements.
"""

from collections import Counter
from dataclasses import dataclass

from fifo_buffer_archive import (Frame, Profile, checked_requests, decode_frame,
                                 natural, packet_bytes, require, sorted_pairs)


@dataclass(frozen=True)
class Entry:
    digest: bytes
    lo: int
    height: int
    last: int
    latest: tuple
    children: tuple | None
    words: int


@dataclass(frozen=True)
class Packet:
    sequence: int
    tokens: tuple


class Link:
    __slots__ = ('entry', 'before', 'after')

    def __init__(self, entry=None):
        self.entry = entry
        self.before = self.after = self


class Cache:
    """Weighted LRU with local inverse edits; no per-query cache clone."""
    def __init__(self, profile, budget):
        require(type(profile) is Profile and natural(budget))
        self.p, self.budget = profile, budget
        self.used, self.sequence = 0, 0
        self.table, self.end, self.journal = {}, Link(), None
        self.work = Counter()

    def key(self, digest):
        return self.p.context, digest

    @staticmethod
    def unlink(link):
        link.before.after, link.after.before = link.after, link.before

    @staticmethod
    def insert_between(link, before, after):
        link.before, link.after = before, after
        before.after = after.before = link

    def begin(self, sequence):
        require(self.journal is None and natural(sequence) and sequence < 1 << self.p.bits and
                sequence == self.sequence,
                'session sequence or outstanding request')
        self.journal = []

    def record(self, operation, node):
        require(self.journal is not None, 'no pending transaction')
        self.journal.append((operation, node, node.before, node.after))
        self.work['journal_edits'] += 1
        self.work['journal_peak'] = max(self.work['journal_peak'], len(self.journal))

    def touch(self, node):
        if node.after is not self.end:
            self.record('move', node)
            self.unlink(node)
            self.insert_between(node, self.end.before, self.end)

    def get(self, digest):
        require(self.journal is not None)
        self.work['lookups'] += 1
        node = self.table.get(self.key(digest))
        if node is None:
            return None
        self.touch(node)
        self.work['hits'] += 1
        return node.entry

    def put(self, entry):
        require(self.journal is not None and type(entry) is Entry)
        key = self.key(entry.digest)
        previous = self.table.get(key)
        if previous is not None:
            require(previous.entry == entry, 'inconsistent decoded cache entry')
            self.touch(previous)
            return
        if entry.words > self.budget:
            self.work['bypasses'] += 1
            return
        while self.used+entry.words > self.budget:
            node = self.end.after
            self.record('evict', node)
            self.unlink(node)
            del self.table[self.key(node.entry.digest)]
            self.used -= node.entry.words
            self.work['evictions'] += 1
        node = Link(entry)
        self.record('insert', node)
        self.insert_between(node, self.end.before, self.end)
        self.table[key] = node
        self.used += entry.words
        self.work['admissions'] += 1
        self.work['words_peak'] = max(self.work['words_peak'], self.used)

    def commit(self):
        require(self.journal is not None)
        self.journal = None
        self.sequence += 1
        self.work['commits'] += 1

    def rollback(self):
        require(self.journal is not None)
        for operation, node, before, after in reversed(self.journal):
            if operation == 'insert':
                self.unlink(node)
                del self.table[self.key(node.entry.digest)]
                self.used -= node.entry.words
            elif operation == 'evict':
                self.insert_between(node, before, after)
                self.table[self.key(node.entry.digest)] = node
                self.used += node.entry.words
            else:
                self.unlink(node)
                self.insert_between(node, before, after)
            self.work['undo_edits'] += 1
        self.journal = None
        self.work['rollbacks'] += 1

    def inspect(self):
        """Linear diagnostic only: never called by the query/session protocol."""
        entries, seen, node, before = [], set(), self.end.after, self.end
        while node is not self.end:
            assert id(node) not in seen and node.before is before
            seen.add(id(node))
            assert self.table[self.key(node.entry.digest)] is node
            entries.append(node.entry)
            before, node = node, node.after
        assert self.end.before is before and len(entries) == len(self.table)
        assert self.used == sum(e.words for e in entries) <= self.budget
        return self.sequence, self.used, tuple(entries)


def decode_entry(p, frame, expected, lo, height, ceiling, work):
    last, rows, children = decode_frame(p, frame, expected, lo, height, ceiling, work)
    latest = []
    for pair in sorted_pairs(rows, work):
        if latest and latest[-1][0] == pair[0]:
            latest[-1] = pair
        else:
            latest.append(pair)
    t = (8*p.digest_bytes+p.bits-1)//p.bits
    words = 24+3*t+2*len(latest)+(p.degree*(1+t) if children is not None else 0)
    work['misses'] += 1
    work['decoded_words'] += words
    return Entry(expected, lo, height, last, tuple(latest), children, words)


def check_entry(entry, lo, height, ceiling, is_root):
    require((entry.lo, entry.height) == (lo, height) and entry.last <= ceiling,
            'cached coordinate/ordinal')
    if is_root:
        require(entry.last == ceiling, 'original root count')


def advance(p, entry, slot, work):
    work['nodes'] += 1
    if not entry.height:
        require(slot == entry.lo)
        return True, entry.last, None, 0, 0
    lo, hi = 0, len(entry.latest)
    while lo < hi:
        mid = (lo+hi)//2
        work['search_comparisons'] += 1
        if entry.latest[mid][0] < slot:
            lo = mid+1
        else:
            hi = mid
    if lo < len(entry.latest) and entry.latest[lo][0] == slot:
        return True, entry.latest[lo][1], None, 0, 0
    shift = p.digit_bits*(entry.height-1)
    side = (slot-entry.lo) >> shift
    child = entry.children[side] if entry.children is not None else None
    return False, None, child, entry.lo+(side << shift), entry.height-1


def validate_query(cache, pin, slot):
    checked_requests(pin, (slot,))
    require(pin.profile == cache.p, 'cache profile')


def verify_cached(pin, slot, packet, cache, work=None):
    """Uses only the trusted cache, original pin, query and incoming bytes."""
    validate_query(cache, pin, slot)
    require(type(packet) is Packet and type(packet.tokens) is tuple)
    work = Counter() if work is None else work
    cache.begin(packet.sequence)
    try:
        expected, lo, height, ceiling = pin.root, 0, pin.height, pin.rows-1
        at, answer = 0, None
        while expected is not None:
            require(at < len(packet.tokens), 'missing node token')
            token = packet.tokens[at]
            at += 1
            if token is None:
                entry = cache.get(expected)
                require(entry is not None, 'unavailable cache reuse')
                work['reuse_tokens'] += 1
            else:
                entry = decode_entry(cache.p, token, expected, lo, height, ceiling, work)
                cache.put(entry)
            check_entry(entry, lo, height, ceiling, at == 1)
            done, answer, expected, lo, height = advance(cache.p, entry, slot, work)
            ceiling = entry.last
            if done:
                break
        require(at == len(packet.tokens), 'extra node tokens')
        cache.commit()
        return answer
    except Exception:
        cache.rollback()
        raise


def frame_from(head, p):
    require(head is not None, 'missing private header')
    chunks, current = [], head.chain
    while current is not None:
        require(len(chunks) < (p.threshold+p.pack-2)//p.pack, 'private chunk cycle')
        chunks.append(current.body)
        current = current.previous
    return Frame(head.body, head.directory.body if head.directory else None, tuple(chunks))


class Mirror:
    def __init__(self, profile, budget):
        self.cache, self.pending, self.work = Cache(profile, budget), None, Counter()

    def prepare(self, snapshot, slot):
        pin, c = snapshot.pin, self.cache
        validate_query(c, pin, slot)
        require(self.pending is None)
        c.begin(c.sequence)
        try:
            expected, lo, height, ceiling = pin.root, 0, pin.height, pin.rows-1
            head, tokens, answer = snapshot.root, [], None
            while expected is not None:
                entry = c.get(expected)
                if entry is None:
                    frame = frame_from(head, c.p)
                    entry = decode_entry(c.p, frame, expected, lo, height, ceiling, self.work)
                    c.put(entry)
                    tokens.append(frame)
                else:
                    tokens.append(None)
                    self.work['reuse_tokens'] += 1
                check_entry(entry, lo, height, ceiling, len(tokens) == 1)
                done, answer, child, new_lo, new_height = advance(c.p, entry, slot, self.work)
                if done:
                    break
                # Private handles choose where to read; the authenticated entry
                # supplies the expected digest. Corrupt hints cannot certify it.
                side = (new_lo-lo) >> (c.p.digit_bits*(height-1))
                head = head.directory.children[side] if head and head.directory else None
                expected, lo, height, ceiling = child, new_lo, new_height, entry.last
            self.pending = Packet(c.sequence, tuple(tokens))
            return self.pending, answer
        except Exception:
            c.rollback()
            raise

    def ack(self, sequence):
        require(self.pending is not None and natural(sequence) and
                sequence == self.pending.sequence, 'wrong acknowledgement')
        self.cache.commit()
        self.pending = None

    def abort(self, sequence):
        require(self.pending is not None and natural(sequence) and
                sequence == self.pending.sequence, 'wrong abort')
        self.cache.rollback()
        self.pending = None


def packet_body_bytes(packet):
    return packet_bytes(tuple(t for t in packet.tokens if t is not None))
