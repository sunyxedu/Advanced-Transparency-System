"""Append-only Patricia wavelet trie with run-compressed historical routing at newly born forks."""

from array import array

from packed_digit_runs import require


class Vector:
    def __init__(self, first, count):
        self.first, self.run, self.size = first, count, count
        self.bits, self.before = array('Q'), array('Q')
        self.ones = first * count

    def append(self, bit):
        offset = (self.size-self.run) % 64
        if offset == 0:
            self.bits.append(0)
            self.before.append(self.ones)
        if bit:
            self.bits[-1] |= 1 << offset
            self.ones += 1
        self.size += 1

    def rank(self, bit, end):
        require(0 <= end <= self.size, 'rank beyond routing vector')
        if end <= self.run:
            ones = self.first * end
        elif end == self.size:
            ones = self.ones
        else:
            block, offset = divmod(end-self.run, 64)
            ones = self.before[block] + (self.bits[block] & ((1 << offset)-1)).bit_count()
        return ones if bit else end-ones

    def select(self, bit, local, end):
        """Invert rank within the requested historic cut, returning a zero-based row."""
        require(0 < local <= self.rank(bit,end), 'invalid local routing rank')
        if self.first == bit:
            if local <= self.run:
                return local-1
        lo, hi = self.run, end-1
        while lo < hi:
            mid = (lo+hi)//2
            if self.rank(bit, mid+1) >= local:
                hi = mid
            else:
                lo = mid+1
        return lo


class Node:
    def __init__(self, key, split, size=1, children=(), vector=None):
        self.key, self.split, self.size = key, split, size
        self.children, self.vector = children, vector


class Routes:
    def __init__(self, height):
        self.height = height
        self.root = None

    def side(self, key, split):
        return (key >> (self.height-split-1)) & 1

    def append(self, key):
        require(0 <= key < 1 << self.height, 'invalid route')
        runs = []
        def record(stop, value):
            if (runs[-1][0] if runs else 0) < stop:
                if runs and runs[-1][1] == value:
                    runs[-1] = stop, value
                else:
                    runs.append((stop, value))
        def visit(old):
            if old is None:
                record(self.height, 1)
                return Node(key, self.height)
            common = self.height - (key ^ old.key).bit_length()
            if common < old.split:
                bit = self.side(key, common)
                vector = Vector(1-bit, old.size)
                vector.append(bit)
                new_leaf = Node(key, self.height)
                children = [new_leaf, old] if bit == 0 else [old, new_leaf]
                record(common, old.size+1)
                record(self.height, 1)
                return Node(old.key, common, old.size+1, children, vector)
            old.size += 1
            record(old.split, old.size)
            if old.split < self.height:
                bit = self.side(key, old.split)
                old.vector.append(bit)
                old.children[bit] = visit(old.children[bit])
            return old
        self.root = visit(self.root)
        return runs

    def groups(self, key, end):
        """Nonempty complementary prefix groups and the exact target, each with an inverse rank path."""
        node, path = self.root, []
        while node is not None and end:
            common = self.height - (key ^ node.key).bit_length()
            if common < node.split:
                yield common+1, end, path
                return
            if node.split == self.height:
                yield self.height+1, end, path
                return
            bit = self.side(key, node.split)
            other = node.vector.rank(1-bit,end)
            if other:
                yield node.split+1, other, [*path, (node.vector, 1-bit, end)]
            path.append((node.vector,bit,end))
            node, end = node.children[bit], end-other

    @staticmethod
    def locate(path, local):
        for vector, bit, end in reversed(path):
            local = vector.select(bit,local,end)+1
        return local-1

    def sizes(self):
        nodes = vectors = entries = 0
        todo = [self.root] if self.root else []
        while todo:
            node = todo.pop()
            nodes += 1
            if node.vector is not None:
                vectors += 1
                entries += len(node.vector.bits) + len(node.vector.before)
                todo.extend(node.children)
        return dict(patricia_nodes=nodes, routing_vectors=vectors, packed_uint64_words=entries)
