"""Native historical witnesses for ordered trees whose shapes change at every issue."""

from bisect import bisect_left
from dataclasses import dataclass
from hashlib import sha256
from heapq import heappop, heappush
from struct import pack

from weighted_group_dictionary import branch


def bit_reversal(width):
    if width < 2 or width & (width - 1):
        raise ValueError("key count must be a power of two")
    height = width.bit_length() - 1
    return tuple(int(f"{key:0{height}b}"[::-1], 2) for key in range(width))


@dataclass(frozen=True, slots=True, eq=False)
class Node:
    start: int
    end: int
    digest: bytes
    left: object = None
    right: object = None

    @property
    def size(self):
        return self.end - self.start


def leaf_digest(key, version):
    return sha256(b"\x00rotating-key" + pack(">QQ", key, version)).digest()


def split(start, end, pivot, mode):
    middle = (start + end) // 2
    if mode == "fixed" or not start <= pivot < end:
        return middle
    margin = (end - start + 2) // 3
    return max(start + margin, min(end - margin, pivot + 1))


class History:
    """Fixture producer. Time counts raw writes, while roots occur at batch ends."""

    def __init__(self, width, writes, batch, mode="online", key_order="sorted"):
        self.cycle = bit_reversal(width)
        if batch < 1 or width % batch or writes % batch or writes < 2 * width:
            raise ValueError("incomplete source calendar")
        if mode not in {"fixed", "online", "lookahead"} or key_order not in {"sorted", "temporal"}:
            raise ValueError("unknown layout")
        if key_order == "temporal" and mode != "fixed":
            raise ValueError("temporal-order control uses a fixed perfect tree")
        self.width = width
        self.batch = batch
        self.writes = writes
        self.roots = {}
        self.nodes = {}
        self.layout = list(range(width)) if key_order == "sorted" else self.cycle
        self.rank = {key: i for i, key in enumerate(self.layout)}
        version = [0] * width

        def build(start, end, pivot):
            if end - start == 1:
                key = self.layout[start]
                digest = leaf_digest(key, version[key])
                if digest not in self.nodes:
                    self.nodes[digest] = Node(start, end, digest)
            else:
                cut = split(start, end, pivot, mode)
                left = build(start, cut, pivot)
                right = build(cut, end, pivot)
                digest = branch(left.size, left.digest, right.size, right.digest)
                if digest not in self.nodes:
                    self.nodes[digest] = Node(start, end, digest, left, right)
            return self.nodes[digest]

        for date in range(0, writes + 1, batch):
            if date:
                for time in range(date - batch, date):
                    version[self.cycle[time % width]] = time + 1
            pivot_time = date + batch if mode == "lookahead" else max(0, date - 1)
            pivot = self.rank[self.cycle[pivot_time % width]]
            self.roots[date] = build(0, width, pivot)


def walk(root):
    stack = [root]
    while stack:
        here = stack.pop()
        yield here
        if here.left is not None:
            stack.extend((here.right, here.left))


def frontier(root, targets):
    """Return the compact native sibling cut and each sibling's actual fork."""
    targets = tuple(sorted(targets))
    if not targets or len(set(targets)) != len(targets) or not root.start <= targets[0] <= targets[-1] < root.end:
        raise ValueError("targets must be nonempty, in range and unique")
    found = []

    def visit(node, begin, end):
        if node.left is None:
            return
        cut = bisect_left(targets, node.right.start, begin, end)
        if begin == cut:
            found.append((node.left, node))
        else:
            visit(node.left, begin, cut)
        if cut == end:
            found.append((node.right, node))
        else:
            visit(node.right, cut, end)

    visit(root, 0, len(targets))
    return found


def joined_block(root, gates):
    """Split the largest remaining piece. Every charged gate covers >= size/gates."""
    if gates < 1 or root.size < 2 * gates:
        raise ValueError("too few leaves for the requested block")
    pieces = [(-root.size, root.start, root)]
    block = []
    for _ in range(gates):
        _, _, node = heappop(pieces)
        block.append(node)
        for child in (node.left, node.right):
            heappush(pieces, (-child.size, child.start, child))
    return tuple(block)


def candidates(root, targets, gates, balance_denominator=8):
    if balance_denominator < 2:
        raise ValueError("invalid balance threshold")
    result = []
    for sibling, parent in frontier(root, targets):
        if sibling.size < 2 * gates:
            continue
        if min(parent.left.size, parent.right.size) * balance_denominator < parent.size:
            continue
        if len(targets) > 1 and parent.size * 2 * len(targets) > root.size:
            continue
        result.append(joined_block(sibling, gates))
    return result


def recover_sweep(before, after, cutoff, targets):
    """Cold compact siblings using only two consecutive complete-cycle snapshots."""
    fresh = 0

    def restore(old, new):
        nonlocal fresh
        if old.end <= cutoff:
            return new.digest
        if old.start >= cutoff:
            return old.digest
        left = restore(old.left, new.left)
        right = restore(old.right, new.right)
        fresh += 1
        return branch(old.left.size, left, old.right.size, right)

    old_cut = frontier(before, targets)
    new_cut = frontier(after, targets)
    return {
        (old.start, old.end): restore(old, new)
        for (old, _), (new, _) in zip(old_cut, new_cut, strict=True)
    }, fresh
