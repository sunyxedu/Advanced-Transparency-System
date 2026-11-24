"""Finite exact XOR-advice analysis for typed native hash computations.

Coordinates are distinct nonpublic node versions. A native call contributes
its coordinate only after both original private operands can be reconstructed.
Primitive leaves and independently granted digests are omitted from the masks.
"""

from collections import deque
from itertools import combinations
from math import comb


def bits(mask):
    """Yield the ascending set bit indices in an unsigned mask."""
    if mask < 0:
        raise ValueError("negative mask")
    while mask:
        bit = mask & -mask
        yield bit.bit_length() - 1
        mask ^= bit


def combine(selector, words):
    value = 0
    for index in bits(selector):
        value ^= words[index]
    return value


class Span:
    """Gaussian elimination with an explicit recipe in the original words."""

    def __init__(self, rows=()):
        self.pivots = {}
        self.basis = []
        for i, row in enumerate(rows):
            if row < 0:
                raise ValueError("negative row")
            remainder, recipe = self.reduce(row)
            if remainder:
                self.pivots[remainder.bit_length()] = remainder, recipe ^ (1 << i)
                self.basis.append(row)

    def reduce(self, row):
        recipe = 0
        while row:
            entry = self.pivots.get(row.bit_length())
            if entry is None:
                break
            pivot, uses = entry
            row ^= pivot
            recipe ^= uses
        return row, recipe

    def recipe(self, row):
        remainder, recipe = self.reduce(row)
        return None if remainder else recipe


def short_basis(rows, weight):
    """Span of all codewords of weight <= weight, computed exactly.

    Enumerates the smaller candidate family (subsets of supported columns or
    combinations of independent rows). Intended for bounded audit instances.
    """
    if weight < 0:
        raise ValueError("negative weight")
    space = Span(rows)
    if all(row.bit_count() <= weight for row in space.basis):
        return tuple(space.basis)
    support = 0
    for row in space.basis:
        support |= row
    positions = tuple(bits(support))
    cutoff = min(weight, len(positions))
    by_column = sum(comb(len(positions), size) for size in range(1, cutoff + 1))
    if by_column < (1 << len(space.basis)):
        words = (sum(1 << i for i in group) for size in range(1, cutoff + 1)
                 for group in combinations(positions, size))
        selected = (word for word in words if space.recipe(word) is not None)
    else:
        def candidates():
            word = 0
            for i in range(1, 1 << len(space.basis)):
                word ^= space.basis[(i & -i).bit_length() - 1]
                if word.bit_count() <= weight:
                    yield word
        selected = candidates()
    shortened = Span()
    for word in selected:
        if shortened.recipe(word) is None:
            shortened = Span((*shortened.basis, word))
            if len(shortened.basis) == len(space.basis):
                break
    return tuple(shortened.basis)


def cheapest_schedule(parents, demands, rows, limit):
    """Return a shortest genuine hash schedule or None under the budget.

    parents[v] is a mask of private operands for coordinate v. Demands must
    become materializable as ordinary digest words by the end. No search over
    concrete digest values or alternative hash inputs is performed.
    """
    if limit < 0 or demands < 0 or demands >> len(parents):
        raise ValueError("invalid work limit or requested coordinates")
    if any(p < 0 or p >> len(parents) for p in parents):
        raise ValueError("parent mask outside the native coordinates")
    archive = tuple(rows)
    if any(p < 0 or p >> len(parents) for p in archive):
        raise ValueError("archive row outside the native coordinates")
    queue = deque([(0, ())])
    seen = {0}
    while queue:
        hashed, trace = queue.popleft()
        space = Span((*archive, *(1 << i for i in bits(hashed))))
        available = sum(1 << i for i in range(len(parents)) if space.recipe(1 << i) is not None)
        if not demands & ~available:
            return trace
        if len(trace) == limit:
            continue
        for i, required in enumerate(parents):
            added = hashed | (1 << i)
            if not (available & (1 << i) or required & ~available) and added not in seen:
                seen.add(added)
                queue.append((added, (*trace, i)))
    return None


def execute(rows, syndromes, schedule, demands, native):
    """Recover actual digests from the archive and the scheduled oracle calls.

    native(v, get) must hash the genuine operands, using get(i) for private
    operands and its source for public inputs. Integer words preserve all 256
    bits including leading zeroes when converted to fixed-width bytes.
    """
    masks, words = list(rows), list(syndromes)
    if len(masks) != len(words):
        raise ValueError("one encoded word required per row")
    space = Span(masks)

    def get(i):
        path = space.recipe(1 << i)
        if path is None:
            raise ValueError("unknown native operand")
        return combine(path, words)

    for v in schedule:
        words.append(native(v, get))
        masks.append(1 << v)
        space = Span(masks)
    return {i: get(i) for i in bits(demands)}
