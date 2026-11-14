"""One-pass readers for the existing canonical net and chronology proofs.

Source/archive storage is additional. These readers do not implement a
succinct argument or a production byte decoder.
"""

from bisect import bisect_left

from .batch_openings import Atom, Opaque, ordered_indices
from .buffered_anchors import Checkpoint, Wire, empty
from .buffered_transition import Disclosure
from .counted_history import branch_hash, empty_root, leaf_hash, require, split


class Cursor:
    def __init__(self, values):
        self.stream, self.count = iter(values), 0

    def take(self, reason):
        try:
            value = next(self.stream)
        except StopIteration:
            raise ValueError(reason) from None
        self.count += 1
        return value

    def finish(self, reason):
        missing = object()
        require(next(self.stream, missing) is missing, reason)


def net_read(checkpoint, slots, proof):
    require(type(checkpoint) is Checkpoint, 'net shape')
    cp = checkpoint
    require(cp.capacity > 0 and cp.capacity & (cp.capacity - 1) == 0, 'capacity')
    require(0 <= cp.slots <= cp.capacity and 0 <= cp.cut < 1 << cp.width
            and cp.batch > 0, 'net profile')
    ordered_indices(slots, cp.slots)
    source, answers = Cursor(proof), [None] * len(slots)
    work = dict(positions=0, hashes=0, pairs=0, query_visits=0)

    def walk(root, lo, height, ceiling, low, high):
        item = source.take('net framing')
        require(type(item) is Disclosure and type(item.slot_order) is tuple, 'net framing')
        work['query_visits'] += high - low
        if item.body is None:
            require(root == empty(cp.width, cp.batch, lo, height)
                    and not item.slot_order, 'empty body')
            return
        body = item.body
        require(type(body) is Wire and (body.width, body.batch, body.lo, body.height)
                == (cp.width, cp.batch, lo, height), 'body coordinates')
        require(len(body.pairs) <= 2 * cp.batch
                and len(body.children) == (2 if height else 0), 'body shape')
        require(body.root() == root and 0 <= body.last <= ceiling, 'body binding')
        work['hashes'] += 1
        require(all(type(s) is int and type(r) is int and lo <= s < lo + (1 << height)
                    and s < cp.slots and 0 <= r <= body.last for s, r in body.pairs),
                'body entries')
        require(all(x[1] < y[1] for x, y in zip(body.pairs, body.pairs[1:])), 'body row order')
        require(len(item.slot_order) == len(body.pairs), 'helper length')
        ordered, seen = [], [False] * len(body.pairs)
        for index in item.slot_order:
            require(type(index) is int and 0 <= index < len(seen) and not seen[index], 'helper')
            seen[index] = True
            pair = body.pairs[index]
            require(not ordered or ordered[-1][0] < pair[0], 'helper order')
            ordered.append(pair)
        work['pairs'] += len(ordered)
        if not height:
            require(not body.pairs and high == low + 1 and slots[low] == lo
                    and answers[low] is None, 'leaf')
            answers[low] = body.last
            return
        middle, cursor = lo + (1 << (height - 1)), 0
        pivot = bisect_left(slots, middle, low, high)
        left_active = right_active = False
        for output in range(low, high):
            if answers[output] is not None:
                continue
            slot = slots[output]
            while cursor < len(ordered) and ordered[cursor][0] < slot:
                cursor += 1
            if cursor < len(ordered) and ordered[cursor][0] == slot:
                answers[output] = ordered[cursor][1]
            elif slot < middle:
                left_active = True
            else:
                right_active = True
        left_root, right_root = body.children
        next_ceiling = body.last
        # Only scalar frame data and child digests survive recursion.
        del body, item, ordered, seen
        if left_active:
            walk(left_root, lo, height - 1, next_ceiling, low, pivot)
        if right_active:
            walk(right_root, middle, height - 1, next_ceiling, pivot, high)

    if slots:
        walk(cp.root, 0, cp.capacity.bit_length() - 1, cp.cut - 1, 0, len(slots))
    source.finish('extra net bodies')
    work['positions'] = source.count
    return tuple(answers), work


def tree_read(context, domain, root, count, indices, proof):
    ordered_indices(indices, count)
    source, values, hashes = Cursor(proof), [], 0

    def walk(size, start, low, high):
        nonlocal hashes
        if low == high or size == 1:
            item = source.take('tree proof truncated')
            if low == high:
                require(type(item) is Opaque and type(item.root) is str and len(item.root) == 64,
                        'opaque hash')
                return item.root
            require(type(item) is Atom and high == low + 1 and indices[low] == start, 'tree leaf')
            values.append(item.value)
            hashes += 1
            return leaf_hash(context, domain, item.value)
        left = split(size)
        pivot = bisect_left(indices, start + left, low, high)
        a = walk(left, start, low, pivot)
        b = walk(size - left, start + left, pivot, high)
        hashes += 1
        return branch_hash(context, domain, size, a, b)

    if indices:
        require(walk(count, 0, 0, len(indices)) == root, 'tree root')
    source.finish('extra tree proof')
    return tuple(values), hashes


class AppendFrontier:
    def __init__(self, context, domain, count, root, frontier):
        require(type(count) is int and count >= 0 and type(frontier) is tuple, 'frontier types')
        sizes = [1 << i for i in reversed(range(count.bit_length())) if count >> i & 1]
        require(len(frontier) == len(sizes)
                and all(type(x) is str and len(x) == 64 for x in frontier), 'frontier framing')
        self.context, self.domain, self.count = context, domain, count
        self.peaks, self.hashes, self.closed = list(zip(sizes, frontier)), 0, False
        require(self.fold() == root, 'old frontier root')

    def fold(self):
        if not self.peaks:
            return empty_root(self.context, self.domain)
        size, out = self.peaks[-1]
        for left_size, left in reversed(self.peaks[:-1]):
            size += left_size
            out = branch_hash(self.context, self.domain, size, left, out)
            self.hashes += 1
        return out

    def append(self, value):
        require(not self.closed, 'closed frontier')
        size, out = 1, leaf_hash(self.context, self.domain, value)
        self.hashes += 1
        while self.peaks and self.peaks[-1][0] == size:
            _, left = self.peaks.pop()
            size *= 2
            out = branch_hash(self.context, self.domain, size, left, out)
            self.hashes += 1
        self.peaks.append((size, out))
        self.count += 1

    def finish(self):
        require(not self.closed, 'closed frontier')
        self.closed = True
        root = self.fold()
        return self.count, root, self.hashes
