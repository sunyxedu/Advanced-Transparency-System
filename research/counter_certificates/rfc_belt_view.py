"""Read original RFC-shaped trees directly from a typed belt's immutable mountains."""

from dataclasses import dataclass

from packed_digit_runs import require


@dataclass(frozen=True, slots=True, eq=False)
class Branch:
    start: int
    stop: int
    digest: bytes
    left: object
    right: object


def parent(domain, left, right):
    return Branch(left.start, right.stop, domain.join(left.digest, right.digest), left, right)


def prefix_blocks(mountains, stop):
    for node in mountains:
        if node.start >= stop:
            return
        if node.stop <= stop:
            yield node
            continue
        # Exactly one perfect mountain can straddle the requested boundary.
        while node.stop > stop:
            if node.left.stop >= stop:
                node = node.left
            else:
                yield node.left
                node = node.right
        yield node
        return


class Cut:
    def __init__(self, domain, mountains, n):
        self.n = n
        peaks = []
        for node in prefix_blocks(mountains, n):
            while peaks and peaks[-1].stop-peaks[-1].start == node.stop-node.start:
                node = parent(domain, peaks.pop(), node)
            peaks.append(node)
        root = peaks.pop() if peaks else None
        while peaks:
            root = parent(domain, peaks.pop(), root)
        self.root = root.digest if root else domain.empty
        self._nodes = {(0, n): root} if root else {}

    def subroot(self, start, size):
        end = start+size
        require(0 <= start < end <= self.n and
                (end == self.n or (size.bit_count() == 1 and start % size == 0)), 'RFC subtree')
        block = start, end
        missing = []
        while block not in self._nodes:
            missing.append(block)
            lo, hi = block
            if hi == self.n:
                block = lo-(lo & -lo), hi
            else:
                width = 2*(hi-lo)
                lo -= lo % width
                block = lo, min(self.n, lo+width)
        for child in reversed(missing):
            node = self._nodes[block]
            for side in (node.left, node.right):
                self._nodes[side.start, side.stop] = side
            require(child in self._nodes, 'range is not an original RFC subtree')
            block = child
        return self._nodes[block].digest


class BeltDirectory:
    def __init__(self, belt):
        self.belt = belt

    def at(self, n):
        require(type(n) is int and 0 <= n <= self.belt.manager.count, 'original RFC size')
        return Cut(self.belt.stream.tree, self.belt.mountains(), n)

    def root(self):
        return self.at(self.belt.manager.count).root
