"""Authenticated single-slot FIFO reads with a public one-sided residual filter.

The pinned root is supplied by a correct builder. Negative decisions skip the
pending chain. Positive decisions use the complete ordinary FIFO opening.
"""

from dataclasses import dataclass
from hashlib import sha256

import fifo_buffer_archive as fifo


@dataclass(frozen=True)
class Screen:
    kind: str
    bloom_bits: int = 16

    def __post_init__(self):
        if self.kind not in ('bounds', 'bloom') or self.bloom_bits not in (8, 16, 32, 64):
            raise ValueError('public filter profile')

    def bloom_mask(self, p, lo, height, slot):
        data = b'fifo-screen-cell/v1\0' + p.context
        hashed = sha256(data + p.number(lo) + p.number(height) + p.number(slot)).digest()
        first, second = int.from_bytes(hashed[:8], 'big'), int.from_bytes(hashed[8:16], 'big')
        return (1 << (first % self.bloom_bits)) | (1 << (second % self.bloom_bits))

    def encode(self, p, lo, height, slots):
        if not height:
            return b''
        mask = 0
        if self.kind == 'bloom':
            for slot in slots:
                mask |= self.bloom_mask(p, lo, height, slot)
            return mask.to_bytes(self.bloom_bits // 8, 'big')
        shift = p.digit_bits * (height - 1)
        for slot in slots:
            mask |= 1 << ((slot - lo) >> shift)
        bounds = p.number(min(slots, default=0)) + p.number(max(slots, default=0))
        return bounds + mask.to_bytes((p.degree + 7) // 8, 'big')

    def maybe(self, p, lo, height, slot, summary):
        fifo.require(type(summary) is bytes)
        if not height:
            fifo.require(summary == b'')
            return True
        if self.kind == 'bloom':
            fifo.require(len(summary) == self.bloom_bits // 8)
            bits = self.bloom_mask(p, lo, height, slot)
            return (int.from_bytes(summary, 'big') & bits) == bits
        w = p.word_bytes
        fifo.require(len(summary) == 2 * w + (p.degree + 7) // 8)
        low, high = int.from_bytes(summary[:w], 'big'), int.from_bytes(summary[w:2*w], 'big')
        occupied = int.from_bytes(summary[2*w:], 'big')
        side = (slot - lo) >> (p.digit_bits * (height - 1))
        return low <= slot <= high and bool(occupied & (1 << side))

    def bind(self, p, lo, height, last, core, directory, summary):
        fields = p.number(lo) + p.number(height) + p.number(last)
        tag = b'fifo-screen-header/v1\0' + self.kind.encode() + b'\0' + bytes([self.bloom_bits])
        return p.digest(tag + fields + core + p.optional(directory) + summary)


@dataclass(frozen=True)
class Header(fifo.Header):
    core: bytes
    summary: bytes


class Tree(fifo.Tree):
    def __init__(self, profile, screen):
        super().__init__(profile)
        self.screen = screen

    def _header(self, node):
        super()._header(node)
        base = node.header
        slots = [slot for slot, _ in node.pending]
        self.work['screen_build_pairs'] += len(slots)
        summary = self.screen.encode(self.p, node.lo, node.height, slots)
        directory = base.directory.digest if base.directory else None
        digest = self.screen.bind(self.p, base.lo, base.height, base.last,
                                  base.digest, directory, summary)
        header = Header(base.body, digest, base.lo, base.height, base.last,
                        base.chain, base.directory, base.digest, summary)
        self.headers[-1] = node.header = header


@dataclass(frozen=True)
class Frame:
    last: int
    summary: bytes
    core: bytes
    directory: bytes | None
    chunks: tuple


def prove(screen, snapshot, slot):
    p = snapshot.pin.profile
    fifo.checked_requests(snapshot.pin, (slot,))
    node = snapshot.root
    frames = []
    while node is not None:
        disclose = screen.maybe(p, node.lo, node.height, slot, node.summary)
        found, chunks = False, []
        if disclose:
            chunk = node.chain
            while chunk is not None:
                chunks.append(chunk.body)
                found |= any(key == slot for key, _ in chunk.pairs)
                chunk = chunk.previous
        directory = node.directory
        frames.append(Frame(node.last, node.summary, node.body if disclose else node.core,
                            directory.body if directory else None, tuple(chunks)))
        if not node.height or found or directory is None:
            break
        side = (slot - node.lo) >> (p.digit_bits * (node.height - 1))
        node = directory.children[side]
    return tuple(frames)


def verify(screen, pin, slot, frames, work):
    """Verify from a pinned public root. Return the latest ordinal or None."""
    fifo.checked_requests(pin, (slot,))
    fifo.require(type(frames) is tuple)
    p, expected = pin.profile, pin.root
    lo, ceiling, cursor, answer = 0, pin.rows - 1, 0, None
    for height in range(pin.height, -1, -1):
        if expected is None:
            break
        fifo.require(cursor < len(frames))
        frame = frames[cursor]
        cursor += 1
        fifo.require(type(frame) is Frame and type(frame.chunks) is tuple
                     and fifo.natural(frame.last) and frame.last <= ceiling
                     and type(frame.core) is bytes)
        if height == pin.height:
            fifo.require(frame.last == pin.rows - 1)
        disclose = screen.maybe(p, lo, height, slot, frame.summary)
        fifo.require(len(frame.core) <= 1 + 5*p.word_bytes + 2*(1+p.digest_bytes)
                     if disclose else len(frame.core) == p.digest_bytes)
        core = p.digest(frame.core) if disclose else frame.core
        directory = frame.directory
        bound = 1 + 2*p.word_bytes + p.degree*(1 + p.digest_bytes)
        fifo.require(directory is None or (type(directory) is bytes and len(directory) <= bound))
        directory_hash = p.digest(directory) if directory is not None else None
        fifo.require(screen.bind(p, lo, height, frame.last, core,
                                 directory_hash, frame.summary) == expected)
        if disclose:
            body = fifo.Frame(frame.core, directory, frame.chunks)
            last, rows, children = fifo.decode_frame(p, body, core, lo, height, ceiling, work)
            fifo.require(last == frame.last)
            if not height:
                answer = last
                break
            answer = next((ordinal for key, ordinal in reversed(rows) if key == slot), None)
            if answer is not None:
                break
            work['positive_misses'] += 1
        else:
            fifo.require(not frame.chunks)
            work['skipped_chains'] += 1
            children = None
            if directory is not None:
                reader = fifo.Reader(p, directory, b'D', bound)
                fifo.require((reader.number(), reader.number()) == (lo, height))
                children = tuple(reader.optional() for _ in range(p.degree))
                reader.finish()
        span = p.degree**(height - 1)
        child = (slot - lo) // span
        expected = children[child] if children else None
        ceiling, lo = frame.last, lo + child * span
    fifo.require(cursor == len(frames))
    return answer
