"""Exact old-root-only update proofs for the ordinary FIFO comparator.

Non-flushing receives open only a partial tail. Flushes open the complete
old FIFO and directory. This is an index relation, not a raw semantic audit,
native wire codec, security parameter choice, or performance experiment.
"""

from collections import Counter
from dataclasses import dataclass

import fifo_buffer_archive as fifo


@dataclass(frozen=True)
class Update:
    before: fifo.Pin
    after: fifo.Pin
    frames: tuple

    def body_bytes(self):
        return sum((0 if f.header is None else len(f.header))+
                   (0 if f.directory is None else len(f.directory))+
                   sum(map(len, f.chunks)) for f in self.frames)


@dataclass(frozen=True)
class StreamUpdate:
    before: fifo.Pin
    after: fifo.Pin
    frames: object


class Writer(fifo.Tree):
    def __init__(self, profile):
        super().__init__(profile)
        self.frames, self.frame_sink = [], None

    def _receive(self, node, lo, height, pairs, root_call=False):
        if node is None:
            frame = fifo.Frame(None, None, ())
        else:
            flush = height > 0 and len(node.pending)+len(pairs) >= self.p.threshold_at(height)
            chunks = []
            if flush:
                current = node.chain
                while current:
                    chunks.append(current.body)
                    current = current.previous
            elif height and len(node.pending) % self.p.pack:
                chunks.append(node.chain.body)
            frame = fifo.Frame(node.header.body,
                node.directory.body if flush and node.directory is not None else None,
                tuple(chunks))
        if self.frame_sink is None:
            self.frames.append(frame)
        else:
            self.frame_sink(frame)
        return super()._receive(node, lo, height, pairs, root_call)

    def append_proven(self, slot):
        assert self.frame_sink is None
        before = self.snapshot().pin
        self.frames = []
        after = super().append(slot).pin
        packet = Update(before, after, tuple(self.frames))
        self.frames = []
        return packet

    def append_streamed(self, slot, emit):
        """Emit each old frame once; retain no whole proof in this writer."""
        assert self.frame_sink is None and callable(emit)
        before = self.snapshot().pin
        self.frames, self.frame_sink = [], emit
        try:
            after = super().append(slot).pin
            return before, after
        except Exception:
            # A failed sink may interrupt an in-place receive cascade. This
            # writer cannot publish or continue from an uncertain state.
            self.detached = True
            raise
        finally:
            self.frame_sink = None


@dataclass(frozen=True)
class Header:
    last: int = -1
    generation: int = 0
    length: int = 0
    chain: object = None
    directory: object = None


@dataclass(frozen=True)
class Change:
    lo: int
    level: int
    old_root: object
    old: Header
    incoming: tuple
    new: Header
    root: bytes
    flushed: bool
    old_rows: object = None
    children: object = None


def encode_header(p, lo, height, state):
    if height == 0:
        return b'L'+p.number(lo)+p.number(state.last)
    return (b'H'+b''.join(p.number(x) for x in
            (lo, height, state.last, state.generation, state.length))+
            p.optional(state.chain)+p.optional(state.directory))


def encode_directory(p, lo, height, children):
    assert len(children) == p.degree
    return b'D'+p.number(lo)+p.number(height)+b''.join(p.optional(x) for x in children)


def parse_header(p, frame, expected, lo, height, ceiling, work):
    assert type(frame) is fifo.Frame and type(frame.chunks) is tuple
    if expected is None:
        assert frame.header is frame.directory is None and not frame.chunks
        return Header()
    assert type(frame.header) is bytes
    maximum = 1+5*p.word_bytes+2*(1+p.digest_bytes)
    assert len(frame.header) <= maximum and p.digest(frame.header, work) == expected
    r = fifo.Reader(p, frame.header, b'L' if height == 0 else b'H', maximum)
    if height == 0:
        got_lo, last = r.number(), r.number()
        r.finish()
        assert got_lo == lo and last <= ceiling
        assert frame.directory is None and not frame.chunks
        return Header(last)
    got_lo, got_height, last, generation, length = (r.number() for _ in range(5))
    chain, directory = r.optional(), r.optional()
    r.finish()
    assert (got_lo, got_height) == (lo, height) and last <= ceiling
    assert generation <= last+1 and length < p.threshold_at(height)
    assert (chain is None) == (length == 0)
    return Header(last, generation, length, chain, directory)


def parse_chunk(p, body, expected, lo, height, state, end, work):
    assert type(body) is bytes and expected is not None
    maximum = 1+5*p.word_bytes+1+p.digest_bytes+2*p.pack*p.word_bytes
    assert len(body) <= maximum and p.digest(body, work) == expected
    r = fifo.Reader(p, body, b'C', maximum)
    got_lo, got_height, generation, start, count = (r.number() for _ in range(5))
    previous = r.optional()
    assert (got_lo, got_height, generation) == (lo, height, state.generation)
    assert 1 <= count <= p.pack and start % p.pack == 0 and start+count == end
    assert (previous is None) == (start == 0)
    pairs = tuple((r.number(), r.number()) for _ in range(count))
    r.finish()
    assert all(lo <= slot < lo+(1 << (p.digit_bits*height)) and row <= state.last
               for slot, row in pairs)
    assert all(a[1] < b[1] for a, b in zip(pairs, pairs[1:]))
    work['decoded_pairs'] += count
    return start, previous, pairs


def full_old(p, frame, state, lo, height, work):
    assert len(frame.chunks) <= (p.threshold_at(height)+p.pack-2)//p.pack
    groups, end, expected = [], state.length, state.chain
    for i, body in enumerate(frame.chunks):
        end, expected, pairs = parse_chunk(p, body, expected, lo, height, state, end, work)
        assert i == 0 or len(pairs) == p.pack
        groups.append(pairs)
    assert end == 0 and expected is None
    rows = tuple(pair for group in reversed(groups) for pair in group)
    assert len(rows) == state.length and all(a[1] < b[1] for a, b in zip(rows, rows[1:]))
    children = (None,)*p.degree
    if state.directory is None:
        assert frame.directory is None
    else:
        maximum = 1+2*p.word_bytes+p.degree*(1+p.digest_bytes)
        assert type(frame.directory) is bytes and len(frame.directory) <= maximum
        assert p.digest(frame.directory, work) == state.directory
        r = fifo.Reader(p, frame.directory, b'D', maximum)
        assert (r.number(), r.number()) == (lo, height)
        children = tuple(r.optional() for _ in range(p.degree))
        r.finish()
        work['old_directory_slots'] += p.degree
    work['full_old_pairs'] += len(rows)
    return rows, children


def append_chain(p, lo, height, generation, start, previous, pairs, work):
    """Append at a full-chunk boundary; pairs include the old partial tail."""
    chain = previous
    for at in range(0, len(pairs), p.pack):
        chunk = pairs[at:at+p.pack]
        body = (b'C'+b''.join(p.number(x) for x in
                (lo, height, generation, start, len(chunk)))+p.optional(previous)+
                b''.join(p.number(x) for pair in chunk for x in pair))
        chain = p.digest(body, work)
        work['new_chunk_pairs'] += len(chunk)
        if len(chunk) == p.pack:
            previous, start = chain, start+p.pack
    return chain


def compute(before, slot, frames, work=None, changes=None):
    """Return the computed pin; do not read any claimed new root or writer."""
    assert type(frames) is tuple
    return _compute(before, slot, iter(frames), work, changes)


def compute_stream(before, slot, frames, work=None):
    """Consume a one-pass iterator, retaining no list of frames or effects."""
    assert iter(frames) is frames
    return _compute(before, slot, frames, work, None, True)


def _compute(before, slot, frames, work, changes, measure_stack=False):
    fifo.checked_requests(before, ())
    p = before.profile
    assert fifo.natural(slot) and slot <= before.slots
    assert before.rows+1 < 1 << p.bits
    work = Counter() if work is None else work
    active, height, expected = 0, before.height, before.root
    if slot >= before.capacity:
        assert slot == before.slots == before.capacity and before.rows > 0
        height += 1
        assert height*p.digit_bits <= p.bits
        children = (before.root,)+(None,)*(p.degree-1)
        directory = p.digest(encode_directory(p, 0, height, children), work)
        expected = p.digest(encode_header(p, 0, height,
                                         Header(before.rows-1, directory=directory)), work)
        work['growth_directory_slots'] += p.degree

    def receive(old_root, lo, level, pairs, root_call=False):
        nonlocal active
        active += 1
        if measure_stack:
            work['max_live_receives'] = max(work['max_live_receives'], active)
        try:
            return receive_body(old_root, lo, level, pairs, root_call)
        finally:
            active -= 1

    def receive_body(old_root, lo, level, pairs, root_call):
        capacity = p.threshold_at(level)
        assert 0 < len(pairs) <= capacity
        try:
            frame = next(frames)
        except StopIteration as error:
            raise ValueError('missing receive frame') from error
        state = parse_header(p, frame, old_root, lo, level, before.rows-1, work)
        assert state.last < pairs[0][1]
        assert all(a[1] < b[1] for a, b in zip(pairs, pairs[1:]))
        if root_call:
            assert state.last == before.rows-1
        work['frames'] += 1
        if level == 0:
            assert all(key == lo for key, _ in pairs)
            new = Header(pairs[-1][1])
            root = p.digest(encode_header(p, lo, level, new), work)
            if changes is not None:
                changes.append(Change(lo, level, old_root, state, pairs, new, root, False))
            return root
        length = state.length+len(pairs)
        generation, directory = state.generation, state.directory
        flushed, old_rows, new_children = length >= capacity, None, None
        if flushed:
            work['flushes'] += 1
            work['flush_capacity_sum'] += capacity
            old, children = full_old(p, frame, state, lo, level, work)
            old_rows = old
            combined = old+pairs
            buckets, shift = [[] for _ in range(p.degree)], p.digit_bits*(level-1)
            for key, row in combined[:capacity]:
                buckets[(key-lo) >> shift].append((key, row))
            children = list(children)
            for digit, incoming in enumerate(buckets):
                if incoming:
                    child_capacity = p.threshold_at(level-1)
                    offset = 0
                    while offset < len(incoming):
                        end = min(len(incoming), offset+child_capacity)
                        children[digit] = receive(children[digit], lo+(digit << shift),
                                                  level-1, tuple(incoming[offset:end]))
                        work['split_receives'] += int(offset > 0)
                        offset = end
            directory = p.digest(encode_directory(p, lo, level, children), work)
            new_children = tuple(children)
            generation += 1
            remaining = combined[capacity:]
            chain = append_chain(p, lo, level, generation, 0, None, remaining, work)
            length = len(remaining)
            work['new_directory_slots'] += p.degree
        else:
            assert frame.directory is None
            start, previous, tail = state.length, state.chain, ()
            if state.length % p.pack:
                assert len(frame.chunks) == 1
                start, previous, tail = parse_chunk(p, frame.chunks[0], state.chain, lo,
                                                    level, state, state.length, work)
                assert len(tail) == state.length % p.pack
                work['partial_old_pairs'] += len(tail)
            else:
                assert not frame.chunks
            chain = append_chain(p, lo, level, generation, start, previous, tail+pairs, work)
        new = Header(pairs[-1][1], generation, length, chain, directory)
        root = p.digest(encode_header(p, lo, level, new), work)
        if changes is not None:
            changes.append(Change(lo, level, old_root, state, pairs, new, root,
                                  flushed, old_rows, new_children))
        return root

    root = receive(expected, 0, height, ((slot, before.rows),), True)
    sentinel = object()
    assert next(frames, sentinel) is sentinel and active == 0
    result = fifo.Pin(p, before.rows+1, before.slots+int(slot == before.slots), height, root)
    fifo.checked_requests(result, ())
    return result


class Verifier:
    def __init__(self, profile):
        self.pin = fifo.Pin(profile, 0, 0, 0, None)
        self.accepted, self.work = 0, Counter()

    def advance(self, slot, proof):
        work = Counter()
        try:
            assert type(proof) is Update and proof.before == self.pin
            result = compute(self.pin, slot, proof.frames, work)
            assert result == proof.after
        except (AssertionError, AttributeError, IndexError, KeyError, TypeError, ValueError, OverflowError):
            self.work.update(work)
            self.work['rejected'] += 1
            return False
        self.pin = result
        self.accepted += 1
        self.work.update(work)
        self.work['accepted'] += 1
        return True

    def advance_stream(self, slot, proof):
        work = Counter()
        try:
            assert type(proof) is StreamUpdate and proof.before == self.pin
            result = compute_stream(self.pin, slot, proof.frames, work)
            assert result == proof.after
        except (AssertionError, AttributeError, IndexError, KeyError, TypeError, ValueError, OverflowError):
            peak = work.pop('max_live_receives', 0)
            self.work.update(work)
            self.work['max_live_receives'] = max(self.work['max_live_receives'], peak)
            self.work['rejected'] += 1
            return False
        peak = work.pop('max_live_receives', 0)
        self.work.update(work)
        self.work['max_live_receives'] = max(self.work['max_live_receives'], peak)
        self.pin, self.accepted = result, self.accepted+1
        self.work['accepted'] += 1
        return True
