"""Replay rank tape emissions with authenticated sequential runs in external storage."""

from dataclasses import dataclass, field

from coarse_rank_catalog import digest
from coarse_rank_tape import Counts, Entry, Pin
from linear_belt import Manager
from packed_digit_runs import mask, require


class WordSpool:
    """External scratch interface. A role authenticates every run read from it."""

    def __init__(self):
        self.runs = {}
        self.words = self.peak = self.written = 0

    def start(self, key):
        require(key not in self.runs, 'duplicate live run')
        self.runs[key] = []

    def write(self, key, word):
        self.runs[key].append(word)
        self.words += 1
        self.written += 1
        self.peak = max(self.peak, self.words)

    def stream(self, key):
        return iter(self.runs[key])

    def release(self, key):
        self.words -= len(self.runs.pop(key))


class ChunkRoot:
    def __init__(self, shape, words, chunk_words, word_bytes):
        require(shape.chunks == (words+chunk_words-1)//chunk_words, 'stream geometry')
        self.shape, self.words, self.chunk_words, self.word_bytes = shape, words, chunk_words, word_bytes
        self.block, self.stack = bytearray(), []
        self.used = self.leaves = 0

    def carry(self, value):
        n = self.leaves
        while n & 1:
            value = self.shape.join(self.stack.pop(), value)
            n >>= 1
        self.stack.append(value)
        self.leaves += 1

    def word(self, value):
        require(self.used < self.words and type(value) is int and 0 <= value < 1 << (8*self.word_bytes),
                'stream word')
        self.block.extend(value.to_bytes(self.word_bytes, 'little'))
        self.used += 1
        if self.used % self.chunk_words == 0 or self.used == self.words:
            self.carry(self.shape.leaf(self.leaves, self.block))
            self.block.clear()

    def finish(self):
        require(self.used == self.words and not self.block and self.leaves == self.shape.chunks,
                'truncated stream')
        empty = digest(self.shape.domain+b'E')
        while self.leaves < 1 << self.shape.depth:
            self.carry(empty)
        require(len(self.stack) == 1, 'root frontier')
        return self.stack[0]


@dataclass(frozen=True)
class Run:
    key: tuple
    size: int
    root: bytes


def sorted_accumulator(p, size):
    shape = p.sorted(size)
    words = (size+p.layout.lanes-1)//p.layout.lanes
    return ChunkRoot(shape, words, shape.chunk_words, shape.word_bytes)


class Cursor:
    def __init__(self, p, spool, run):
        self.layout, self.stream, self.run = p.layout, spool.stream(run.key), run
        self.hash = sorted_accumulator(p, run.size)
        self.loaded = self.available = self.buffer = 0

    def window(self):
        p = self.layout
        while self.available < p.lanes and self.loaded < self.run.size:
            word = next(self.stream, None)
            n = min(p.lanes, self.run.size-self.loaded)
            legal = (p.ones*p.digit_mask) & mask(p.width*n)
            require(type(word) is int and word >= 0 and not word & ~legal, 'noncanonical or missing spool word')
            self.hash.word(word)
            self.buffer |= word << (self.available*p.width)
            self.available += n
            self.loaded += n
        take = min(p.lanes, self.available)
        return self.buffer & mask(take*p.width), take

    def advance(self, count):
        require(0 <= count <= self.available, 'spool cursor')
        self.buffer >>= self.layout.width*count
        self.available -= count

    def verify(self):
        end = object()
        require(self.loaded == self.run.size and not self.available and next(self.stream, end) is end
                and self.hash.finish() == self.run.root, 'spool authentication')


@dataclass
class Node:
    tail: list = field(default_factory=list)
    runs: list = field(default_factory=list)


class StreamingTape:
    def __init__(self, p, spool):
        self.p, self.spool, self.positions = p, spool, Counts(p)
        self.manager = Manager(p.domain, False, p.tape_limit)
        self.levels = [[] for _ in range(p.depth)]
        self.poisoned = False
        self.verified_input_runs = self.verified_input_words = 0

    def pin(self):
        require(not self.poisoned, 'incomplete replay')
        return Pin(self.positions.rows, self.positions.slots, self.manager.count, self.manager.root)

    def emit(self, entry):
        self.manager.append_leaf(self.p.domain.leaf(entry.encode()))

    def base(self, key, digits):
        data = self.p.layout.sorted_run(digits)
        root = sorted_accumulator(self.p, data.size)
        self.spool.start(key)
        for word in data.words:
            root.word(word)
            self.spool.write(key, word)
        return Run(key, data.size, root.finish())

    def merged(self, key, left, right):
        p = self.p
        a, b = Cursor(p, self.spool, left), Cursor(p, self.spool, right)
        size = left.size+right.size
        root = sorted_accumulator(p, size)
        self.spool.start(key)
        produced = 0
        while produced < size:
            aw, n = a.window()
            bw, m = b.window()
            word, sides, take = p.layout.merge_window(aw, n, bw, m)
            from_right = sides.bit_count()
            a.advance(take-from_right)
            b.advance(from_right)
            root.word(word)
            self.spool.write(key, word)
            produced += take
        a.verify()
        b.verify()
        result = Run(key, size, root.finish())
        self.spool.release(left.key)
        self.spool.release(right.key)
        self.verified_input_runs += 2
        self.verified_input_words += a.hash.used+b.hash.used
        return result

    def close(self, depth, prefix, node, ordinal):
        p = self.p
        end = self.positions.count(depth, prefix)
        size = p.group
        run = self.base((depth, prefix, end-size, size), node.tail)
        node.tail.clear()
        self.emit(Entry(b'C', (*run.key, ordinal), run.root))
        while node.runs and node.runs[-1].size == size:
            old = node.runs.pop()
            size *= 2
            run = self.merged((depth, prefix, end-size, size), old, run)
            self.emit(Entry(b'C', (*run.key, ordinal), run.root))
        if end % p.period:
            node.runs.append(run)
            return
        require(not node.runs and size == p.period, 'completed local period')
        self.spool.release(run.key)
        shape = p.dense()
        root = ChunkRoot(shape, p.radix, shape.per_chunk, shape.width)
        for digit in range(p.radix):
            root.word(self.positions.count(depth+1, prefix*p.radix+digit))
        self.emit(Entry(b'D', (depth, prefix, end), root.finish()))

    def append(self, slot):
        p = self.p
        require(not self.poisoned and type(slot) is int and 0 <= slot <= self.positions.slots
                and self.positions.rows < p.limit, 'stream admission')
        try:
            ordinal = self.positions.rows
            occurrence = self.positions.append(slot)
            for depth, level in enumerate(self.levels):
                prefix = p.prefix(slot, depth)
                if prefix == len(level):
                    level.append(Node())
                node = level[prefix]
                node.tail.append(p.prefix(slot, depth+1) % p.radix)
                if len(node.tail) == p.group:
                    self.close(depth, prefix, node, ordinal)
            self.emit(Entry(b'P', (ordinal, slot, occurrence)))
        except Exception:
            self.poisoned = True
            raise
