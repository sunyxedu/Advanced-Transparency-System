"""Aligned RFC subtree manifests for a raw block and exact direct-hash preprocessing costs."""

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from vindex_history import digest, uint


def scale(count):
    require(type(count) is int and 0 < count < 1 << 63, "invalid raw block length")
    return 1 << (count.bit_length()-1)


def shape_count(count):
    largest = scale(count)
    return 1 if largest == 1 else largest//2 + min(count-largest+1, largest//2)


def phase(before, count):
    largest = scale(count)
    require(type(before) is int and 0 <= before < (1 << 64)-count, "invalid starting length")
    if largest == 1:
        return 0
    residue = (-before) % largest
    low = residue % (largest//2)
    return low if low > count-largest else residue


def widths(count, shape):
    largest = scale(count)
    require(type(shape) is int and 0 <= shape < shape_count(count), "invalid raw block shape")
    offset = (-shape) % largest
    return aligned_widths(offset, offset+count)


def aligned_widths(start, stop):
    require(uint(start) and uint(stop) and start <= stop, "invalid original interval")
    sizes = []
    while start < stop:
        width = 1 << ((stop-start).bit_length()-1)
        if start:
            width = min(width, start & -start)
        sizes.append(width)
        start += width
    return tuple(sizes)


def fold(peaks):
    right = None
    for node in reversed(peaks):
        right = node if right is None else TreeHash.join(node, right)
    return TreeHash.empty if right is None else right


def push_aligned(stack, size, node):
    while stack and stack[-1][0] == size:
        node = TreeHash.join(stack.pop()[1], node)
        size *= 2
    require(not stack or stack[-1][0] > size, "unaligned raw subtree")
    stack.append((size, node))


def append(before, old_root, old_peaks, count, shape, block_roots):
    require(phase(before, count) == shape and type(old_peaks) is tuple and type(block_roots) is tuple
            and digest(old_root) and len(old_peaks) == before.bit_count() and all(map(digest, old_peaks)),
            "bad opening of starting raw peaks")
    require(fold(old_peaks) == old_root, "wrong starting raw root")
    pieces = widths(count, shape)
    require(len(pieces) == len(block_roots) and all(map(digest, block_roots)), "wrong raw forest length")
    sizes = [1 << bit for bit in reversed(range(before.bit_length())) if before & (1 << bit)]
    stack = list(zip(sizes, old_peaks, strict=True))
    for size, node in zip(pieces, block_roots, strict=True):
        push_aligned(stack, size, node)
    return fold(tuple(root for _, root in stack))


def build_roots(leaves, shape):
    sizes = widths(len(leaves), shape)
    start = 0
    roots = []
    for size in sizes:
        nodes = leaves[start:start+size]
        require(all(map(digest, nodes)), "invalid raw leaf hash")
        while len(nodes) > 1:
            nodes = [TreeHash.join(nodes[i], nodes[i+1]) for i in range(0, len(nodes), 2)]
        roots.append(nodes[0])
        start += size
    return tuple(roots)


def hash_cost(count, starts):
    largest = scale(count)
    starts = tuple(starts)
    require(all(type(x) is int and 0 <= x < 1 << 64 for x in starts), "invalid starting lengths")
    total = 0
    for j in range(1, largest.bit_length()):
        width = 1 << j
        total += sum((count-residue)//width for residue in {(-x) % width for x in starts})
    return total
