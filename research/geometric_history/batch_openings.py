"""Shared old-state disclosures and append frontiers for finite relations.

These are framed research hashes, not CT wire objects or a succinct argument.
The net verifier hashes each disclosed body once; its RAM work is separate.
"""

from bisect import bisect_left
from dataclasses import dataclass

from .buffered_anchors import Checkpoint, Wire, empty
from .buffered_transition import Disclosure
from .counted_history import (branch_hash, empty_root, leaf_hash, require,
                              split)


def ordered_indices(indices, count):
    require(type(indices) is tuple and all(type(i) is int and 0 <= i < count
                                          for i in indices), 'index range')
    require(all(x < y for x, y in zip(indices, indices[1:])), 'index order')


def net_open(arena, checkpoint, slots):
    ordered_indices(slots, checkpoint.slots)
    out = []

    def walk(handle, queries):
        if handle is None:
            out.append(Disclosure(None))
            return
        obj = arena.objects[handle]
        body = obj.data
        assert type(body) is Wire
        order = tuple(sorted(range(len(body.pairs)), key=lambda i: body.pairs[i][0]))
        out.append(Disclosure(body, order))
        if body.height:
            pending = {slot for slot, row in body.pairs}
            middle = body.lo + (1 << (body.height - 1))
            rest = [slot for slot in queries if slot not in pending]
            for side in (0, 1):
                child = [slot for slot in rest if int(slot >= middle) == side]
                if child:
                    walk(obj.edges[side], child)

    if slots:
        walk(checkpoint.handle, slots)
    return tuple(out)


def net_read(checkpoint, slots, proof):
    require(type(checkpoint) is Checkpoint and type(proof) is tuple, 'net shape')
    cp = checkpoint
    require(cp.capacity > 0 and cp.capacity & (cp.capacity - 1) == 0, 'capacity')
    require(0 <= cp.slots <= cp.capacity and 0 <= cp.cut < 1 << cp.width
            and cp.batch > 0, 'net profile')
    ordered_indices(slots, cp.slots)
    answers = [None] * len(slots)
    work = dict(positions=0, hashes=0, pairs=0, query_visits=0)

    def walk(root, lo, height, ceiling, queries):
        at = work['positions']
        require(at < len(proof) and type(proof[at]) is Disclosure, 'net framing')
        item = proof[at]
        work['positions'] += 1
        work['query_visits'] += len(queries)
        require(type(item.slot_order) is tuple, 'helper type')
        if item.body is None:
            require(root == empty(cp.width, cp.batch, lo, height)
                    and not item.slot_order, 'empty body')
            return
        body = item.body
        require(type(body) is Wire and (body.width, body.batch, body.lo, body.height)
                == (cp.width, cp.batch, lo, height), 'body coordinates')
        require(body.root() == root and 0 <= body.last <= ceiling, 'body binding')
        work['hashes'] += 1
        require(len(body.pairs) <= 2 * cp.batch
                and len(body.children) == (2 if height else 0), 'body shape')
        require(all(type(s) is int and type(r) is int
                    and lo <= s < lo + (1 << height) and s < cp.slots
                    and 0 <= r <= body.last for s, r in body.pairs), 'body entries')
        require(all(x[1] < y[1] for x, y in zip(body.pairs, body.pairs[1:])),
                'body row order')
        require(len(item.slot_order) == len(body.pairs), 'helper length')
        ordered, seen = [], [False] * len(body.pairs)
        for i in item.slot_order:
            require(type(i) is int and 0 <= i < len(seen) and not seen[i], 'helper')
            seen[i] = True
            pair = body.pairs[i]
            require(not ordered or ordered[-1][0] < pair[0], 'helper order')
            ordered.append(pair)
        work['pairs'] += len(ordered)
        if not height:
            require(not body.pairs and len(queries) == 1 and queries[0][0] == lo,
                    'leaf')
            answers[queries[0][1]] = body.last
            return
        left, right, cursor = [], [], 0
        middle = lo + (1 << (height - 1))
        for slot, output in queries:
            while cursor < len(ordered) and ordered[cursor][0] < slot:
                cursor += 1
            if cursor < len(ordered) and ordered[cursor][0] == slot:
                answers[output] = ordered[cursor][1]
            else:
                (left if slot < middle else right).append((slot, output))
        if left:
            walk(body.children[0], lo, height - 1, body.last, left)
        if right:
            walk(body.children[1], middle, height - 1, body.last, right)

    if slots:
        walk(cp.root, 0, cp.capacity.bit_length() - 1, cp.cut - 1,
             list(zip(slots, range(len(slots)))))
    require(work['positions'] == len(proof), 'extra net bodies')
    return tuple(answers), work


@dataclass(frozen=True)
class Atom:
    value: object


@dataclass(frozen=True)
class Opaque:
    root: str


def tree_open(tree, indices):
    ordered_indices(indices, tree.count)
    proof = []

    def walk(node, start, low, high):
        if low == high:
            proof.append(Opaque(node.root))
        elif node.count == 1:
            proof.append(Atom(node.value))
        else:
            middle = start + node.left.count
            pivot = bisect_left(indices, middle, low, high)
            walk(node.left, start, low, pivot)
            walk(node.right, middle, pivot, high)

    if indices:
        walk(tree, 0, 0, len(indices))
    return tuple(proof)


def tree_read(context, domain, root, count, indices, proof):
    ordered_indices(indices, count)
    require(type(proof) is tuple, 'tree proof type')
    cursor, hashes, values = 0, 0, []

    def walk(size, start, low, high):
        nonlocal cursor, hashes
        if low == high or size == 1:
            require(cursor < len(proof), 'tree proof truncated')
            item = proof[cursor]
            cursor += 1
            if low == high:
                require(type(item) is Opaque and type(item.root) is str
                        and len(item.root) == 64, 'opaque hash')
                return item.root
            require(type(item) is Atom and high == low + 1
                    and indices[low] == start, 'tree leaf')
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
    require(cursor == len(proof), 'extra tree proof')
    return tuple(values), hashes


def peak_frontier(tree):
    if not tree.count:
        return ()
    if tree.count & (tree.count - 1) == 0:
        return (tree.root,)
    return (tree.left.root,) + peak_frontier(tree.right)


def extend_root(context, domain, count, root, frontier, values):
    """Validate old peak framing, then append values with binary carries."""
    require(type(count) is int and count >= 0 and type(frontier) is tuple,
            'frontier types')
    sizes = [1 << i for i in reversed(range(count.bit_length())) if count >> i & 1]
    require(len(sizes) == len(frontier), 'frontier length')
    require(all(type(x) is str and len(x) == 64 for x in frontier), 'frontier hash')
    peaks, hashes = list(zip(sizes, frontier)), 0

    def fold():
        nonlocal hashes
        if not peaks:
            return empty_root(context, domain)
        size, out = peaks[-1]
        for left_size, left in reversed(peaks[:-1]):
            size += left_size
            out = branch_hash(context, domain, size, left, out)
            hashes += 1
        return out

    require(fold() == root, 'old frontier root')
    new_count = count
    for value in values:
        size, out = 1, leaf_hash(context, domain, value)
        hashes += 1
        while peaks and peaks[-1][0] == size:
            _, left = peaks.pop()
            size *= 2
            out = branch_hash(context, domain, size, left, out)
            hashes += 1
        peaks.append((size, out))
        new_count += 1
    return new_count, fold(), hashes
