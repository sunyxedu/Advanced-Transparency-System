"""Chunk commitments and reconstructible historical sorted digit catalogs."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from packed_digit_runs import Packed, require


def number(value):
    require(type(value) is int and 0 <= value < 1 << 64, 'encoded ordinal')
    return pack('>Q', value)


def digest(data):
    return sha256(data).digest()


@dataclass(frozen=True)
class Chunk:
    body: bytes
    siblings: tuple


class Shape:
    def __init__(self, context, entries, per_chunk):
        require(type(context) is bytes and entries > 0 and per_chunk > 0, 'chunk shape')
        self.entries, self.per_chunk = entries, per_chunk
        self.chunks = (entries+per_chunk-1)//per_chunk
        self.depth = (self.chunks-1).bit_length()
        self.domain = digest(b'ats/coarse-rank/chunks/v1\0'+context+number(entries)+number(per_chunk))

    def length(self, i):
        require(type(i) is int and 0 <= i < self.chunks, 'chunk index')
        return min(self.per_chunk, self.entries-i*self.per_chunk)

    def leaf(self, i, body):
        return digest(self.domain+b'L'+number(i)+body)

    def join(self, left, right):
        return digest(self.domain+b'N'+left+right)

    def read(self, root, i, opening, byte_length):
        self.length(i)
        require(type(opening) is Chunk and type(opening.body) is bytes and
                len(opening.body) == byte_length, 'chunk body')
        require(type(opening.siblings) is tuple and len(opening.siblings) == self.depth, 'chunk path')
        value = self.leaf(i, opening.body)
        for other in opening.siblings:
            require(type(other) is bytes and len(other) == 32, 'chunk digest')
            value = self.join(other, value) if i & 1 else self.join(value, other)
            i >>= 1
        require(value == root, 'chunk root')
        return opening.body


class Tree:
    def __init__(self, shape, bodies):
        self.shape = shape
        leaves = [shape.leaf(i, body) for i, body in enumerate(bodies)]
        require(len(leaves) == shape.chunks, 'chunk count')
        leaves.extend([digest(shape.domain+b'E')]*((1 << shape.depth)-len(leaves)))
        self.levels = [leaves]
        while len(leaves) > 1:
            leaves = [shape.join(leaves[i], leaves[i+1]) for i in range(0, len(leaves), 2)]
            self.levels.append(leaves)
        self.root = leaves[0]

    def open(self, index, body):
        self.shape.length(index)
        siblings = []
        for level in self.levels[:-1]:
            siblings.append(level[index ^ 1])
            index >>= 1
        return Chunk(body, tuple(siblings))


def encode(words, width):
    return b''.join(word.to_bytes(width, 'little') for word in words)


@dataclass(frozen=True)
class Boundaries:
    left: int
    right: int
    chunks: tuple


def neighbors(size, left, right):
    require(type(left) is int and type(right) is int and 0 <= left <= right <= size, 'rank bounds')
    return sorted({i for i in (left-1, left, right-1, right) if 0 <= i < size})


class SortedShape(Shape):
    def __init__(self, context, size, layout, chunk_words):
        self.layout, self.chunk_words = layout, chunk_words
        self.word_bytes = (layout.width*layout.lanes+7)//8
        super().__init__(context+b'S'+number(layout.bits)+number(layout.lanes), size,
                         chunk_words*layout.lanes)

    def frequency(self, root, digit, proof):
        p = self.layout
        require(type(proof) is Boundaries and type(digit) is int and 0 <= digit <= p.digit_mask,
                'rank proof')
        l, r = proof.left, proof.right
        indices = neighbors(self.entries, l, r)
        chunks = sorted({i//self.per_chunk for i in indices})
        require(type(proof.chunks) is tuple and len(proof.chunks) == len(chunks), 'rank openings')
        bodies = {}
        for chunk, opening in zip(chunks, proof.chunks):
            count = self.length(chunk)
            nwords = (count+p.lanes-1)//p.lanes
            bodies[chunk] = self.read(root, chunk, opening, nwords*self.word_bytes)
        def at(i):
            chunk, offset = divmod(i, self.per_chunk)
            w, lane = divmod(offset, p.lanes)
            start = w*self.word_bytes
            word = int.from_bytes(bodies[chunk][start:start+self.word_bytes], 'little')
            return (word >> (lane*p.width)) & p.digit_mask
        require((l == 0 or at(l-1) < digit) and (l == self.entries or at(l) >= digit) and
                (r == 0 or at(r-1) <= digit) and (r == self.entries or at(r) > digit), 'rank neighbors')
        return r-l


class Catalog:
    def __init__(self, shape, data, children=None, routes=None):
        require(shape.layout is data.p and shape.entries == data.size, 'catalog data')
        self.shape, self.base = shape, data if children is None else None
        self.children, self.routes = children, routes
        if children is not None:
            require(routes.size == data.size and sum(c.shape.entries for c in children) == data.size,
                    'merge route size')
        k = shape.chunk_words
        self.tree = Tree(shape, (encode(data.words[j:j+k], shape.word_bytes)
                                 for j in range(0, len(data.words), k)))

    def digit(self, rank):
        require(0 <= rank < self.shape.entries, 'catalog rank')
        node = self
        while node.base is None:
            right_before = node.routes.rank1(rank)
            side = node.routes.at(rank)
            rank = right_before if side else rank-right_before
            node = node.children[side]
        return node.base.at(rank)

    def bound(self, digit, strict):
        lo, hi = 0, self.shape.entries
        while lo < hi:
            mid = (lo+hi)//2
            value = self.digit(mid)
            if value < digit or (strict and value == digit):
                lo = mid+1
            else:
                hi = mid
        return lo

    def slice(self, start, stop):
        return Packed.from_values(self.shape.layout, (self.digit(j) for j in range(start, stop)))

    def open(self, digit):
        s = self.shape
        l, r = self.bound(digit, False), self.bound(digit, True)
        ids = sorted({i//s.per_chunk for i in neighbors(s.entries, l, r)})
        chunks = []
        for i in ids:
            start = i*s.per_chunk
            packed = self.slice(start, start+s.length(i))
            chunks.append(self.tree.open(i, encode(packed.words, s.word_bytes)))
        return Boundaries(l, r, tuple(chunks))


class DenseShape(Shape):
    def __init__(self, context, radix, chunk_words, width):
        self.width = width
        super().__init__(context+b'D'+number(width), radix, chunk_words)

    def count(self, root, digit, opening):
        chunk, offset = divmod(digit, self.per_chunk)
        body = self.read(root, chunk, opening, self.length(chunk)*self.width)
        start = offset*self.width
        return int.from_bytes(body[start:start+self.width], 'little')


class Dense:
    def __init__(self, shape, counters):
        self.shape = shape
        require(len(counters) == shape.entries, 'dense vector')
        k = shape.per_chunk
        self.bodies = [encode(counters[j:j+k], shape.width) for j in range(0, len(counters), k)]
        self.tree = Tree(shape, self.bodies)

    def open(self, digit):
        chunk = digit//self.shape.per_chunk
        return self.tree.open(chunk, self.bodies[chunk])
