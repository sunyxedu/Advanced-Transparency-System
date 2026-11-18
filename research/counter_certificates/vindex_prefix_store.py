"""Online storage for exact historical VIndex compact ranges in one contiguous disk span."""

from array import array
from base64 import b64encode
from bisect import bisect_left, bisect_right
from dataclasses import dataclass
import os
from threading import Lock

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from vindex_history import HEADER, digest, fold, leaf, uint

WORD = 32


def rank_group(rank):
    require(uint(rank), 'invalid prefix size')
    height = (1 + rank.bit_count()).bit_length() - 1
    if 1 + (rank >> height).bit_count() < (1 << height):
        height -= 1
    width = 1 << height
    return rank - rank % width, width


@dataclass(frozen=True)
class Prefix:
    rank: int
    offset: int | None


def write_at(fd, offset, data):
    view = memoryview(data)
    while view:
        count = os.pwrite(fd, view, offset)
        if not count:
            raise OSError('incomplete archive write')
        offset += count
        view = view[count:]


def read_at(fd, offset, size):
    parts = []
    while size:
        part = os.pread(fd, size, offset)
        require(part, 'incomplete archive extent')
        parts.append(part)
        offset += len(part)
        size -= len(part)
    return b''.join(parts)


class PeakFile:
    """A shared word arena. One allocator owns reservations; independent readers use persisted offsets."""

    def __init__(self, file):
        self.file = file
        self.fd = file.fileno()
        self._allocation = Lock()

    def reserve(self, words):
        require(type(words) is int and words > 0, 'invalid extent capacity')
        with self._allocation:
            previous = os.fstat(self.fd).st_size
            require(previous % WORD == 0, 'unaligned peak file')
            os.ftruncate(self.fd, previous + words*WORD)
            return previous // WORD

    def write(self, offset, nodes):
        write_at(self.fd, offset*WORD, b''.join(nodes))

    def read_span(self, offset, words):
        return read_at(self.fd, offset*WORD, words*WORD)

    def frontier(self, prefix):
        require(type(prefix) is Prefix and uint(prefix.rank), 'invalid prefix descriptor')
        rank = prefix.rank
        if not rank:
            require(prefix.offset is None, 'unexpected empty extent')
            return ()
        require(type(prefix.offset) is int and 0 <= prefix.offset <= os.fstat(self.fd).st_size // WORD,
                'invalid peak offset')
        base, _ = rank_group(rank)
        high, rest = base.bit_count(), rank-base
        data = self.read_span(prefix.offset, high+rest)
        peaks = [data[i*WORD:(i+1)*WORD] for i in range(high)]
        low = []
        while rest:
            i = high + rest - 1
            low.append(data[i*WORD:(i+1)*WORD])
            rest &= rest-1
        peaks.extend(reversed(low))
        return tuple(peaks)


class CompactFrontiers:
    """Retain selected RFC prefix frontiers of a growing stream of leaf hashes."""

    def __init__(self, arena):
        self.arena = arena
        self.count, self.peaks = 0, []
        self.base, self.width = 0, 1
        self.base_peaks, self.local = (), []
        self.offset, self.written = None, 0

    def append_leaf(self, node):
        require(digest(node) and uint(self.count+1), 'invalid RFC leaf or prefix size')
        rank = self.count+1
        completed = [node]
        for _ in range((rank & -rank).bit_length()-1):
            node = TreeHash.join(self.peaks.pop(), node)
            completed.append(node)
        self.peaks.append(node)
        self.count = rank
        if rank == self.base+self.width:
            self.base, self.width = rank_group(rank)
            self.base_peaks, self.local = tuple(self.peaks), []
            self.offset, self.written = None, 0
        else:
            self.local.append(node)
        return completed

    def root(self):
        return fold(self.peaks) if self.peaks else TreeHash.empty

    def retain(self):
        if not self.count:
            return Prefix(0, None)
        high = len(self.base_peaks)
        if self.offset is None:
            self.offset = self.arena.reserve(high+self.width-1)
        if self.written < high:
            self.arena.write(self.offset, self.base_peaks)
            self.written = high
        pending = self.local[self.written-high:]
        if pending:
            self.arena.write(self.offset+self.written, pending)
            self.written += len(pending)
        return Prefix(self.count, self.offset)


class PostingFrontiers(CompactFrontiers):
    def __init__(self, arena):
        super().__init__(arena)
        self.last = -1

    def append(self, position):
        require(uint(position) and position > self.last, 'nonincreasing posting')
        self.append_leaf(leaf(position))
        self.last = position


@dataclass
class Chunk:
    prefix: Prefix
    positions: array


class ChunkPages:
    """The VIndex chunk boundary, page target and chunk-visit policy for a single canonical key."""

    def __init__(self, arena, chunk_size=65536):
        require(type(chunk_size) is int and 1 <= chunk_size <= 65536, 'unsupported chunk size')
        self.chunk_size = chunk_size
        self.numbers, self.chunks = [], []
        self.postings = PostingFrontiers(arena)

    def append(self, position):
        require(uint(position) and position > self.postings.last and uint(self.postings.count+1),
                'invalid source ordinal or full posting log')
        number, relative = divmod(position, self.chunk_size)
        if not self.numbers or number != self.numbers[-1]:
            prefix = self.postings.retain()
            self.numbers.append(number)
            self.chunks.append(Chunk(prefix, array('H')))
        self.postings.append(position)
        self.chunks[-1].positions.append(relative)

    def page(self, cutoff, input_size):
        require(uint(cutoff) and uint(input_size) and cutoff <= input_size,
                'invalid value page request')
        if not cutoff:
            return None
        i = bisect_right(self.numbers, (cutoff-1)//self.chunk_size)
        groups, total = [], 0
        while i and total < 100 and len(groups) < 16:
            i -= 1
            base = self.numbers[i]*self.chunk_size
            chunk = self.chunks[i]
            stop = bisect_left(chunk.positions, cutoff-base)
            if stop:
                groups.append([base+x for x in chunk.positions[:stop]])
                total += stop
        if not groups:
            return None
        prefix = self.chunks[i].prefix
        peaks = self.postings.arena.frontier(prefix)
        header = [HEADER, f'preceding {prefix.rank}'.encode(), *(b64encode(v) for v in peaks), b'']
        rows = (str(x).encode() for group in reversed(groups) for x in group)
        return b'\n'.join([*header, *rows, b''])
