"""Shared proofs for authenticated rows of an immutable prefix, with an optional public prefix cache."""

from bisect import bisect_left
from dataclasses import dataclass
from fractions import Fraction
from math import comb

from ct_cold_disclosure import TreeHash, visit
from packed_digit_runs import require
from rank_page_cover import split_size
from rfc_catalog_query import verify_consistency
from vindex_history import digest, uint


def expected_siblings(n, candidates, batch):
    positions = tuple(sorted(candidates))
    total = len(positions)
    require(uint(n) and 0 < batch <= total and len(set(positions)) == total and
            all(uint(i) and i < n for i in positions), "invalid row population")
    denominator = comb(total, batch)

    def score(base, size, lo, hi):
        if size == 1 or lo == hi:
            return 0
        width = split_size(size)
        mid = bisect_left(positions, base + width, lo, hi)
        occupied = denominator - comb(total - (hi - lo), batch)
        return occupied + score(base, width, lo, mid) + score(base + width, size - width, mid, hi)

    return 1 - batch + Fraction(score(0, n, 0, total), denominator)


@dataclass(frozen=True, slots=True)
class PrefixCache:
    size: int
    root: bytes
    cells: tuple

    def __post_init__(self):
        count = len(self.cells)
        require(uint(self.size) and self.size > 0 and self.size.bit_count() == 1 and digest(self.root) and
                type(self.cells) is tuple and 0 < count <= self.size and count.bit_count() == 1 and
                all(map(digest, self.cells)),
                "invalid prefix cache")
        layer = self.cells
        while len(layer) > 1:
            layer = tuple(TreeHash.join(left, right) for left, right in zip(layer[::2], layer[1::2], strict=True))
        require(layer[0] == self.root, "prefix cache does not match the authenticated prefix root")

    def groups(self, positions):
        ids = sorted(positions)
        require(len(set(ids)) == len(ids) and all(uint(i) and i < self.size for i in ids),
                "repeated or out-of-range row")
        width = self.size // len(self.cells)
        groups = {}
        for i in ids:
            cell, offset = divmod(i, width)
            groups.setdefault(cell, []).append((offset, offset + 1))
        return width, groups

    def open(self, retained, positions):
        require(retained.n == self.size and retained.root == self.root, "wrong retained prefix")
        width, groups = self.groups(positions)
        proof = []
        for cell, spans in groups.items():
            def outside(offset, size):
                proof.append(retained.subroot(cell * width + offset, size))
            visit(width, spans, outside, lambda _: None, lambda _left, _right: None)
        return tuple(proof)

    def check(self, current_size, current_root, bridge, row_hashes, proof):
        verify_consistency(self.size, current_size, self.root, current_root, bridge)
        require(isinstance(row_hashes, dict) and all(map(digest, row_hashes.values())) and
                isinstance(proof, (list, tuple)) and all(map(digest, proof)), "bad row disclosure")
        width, groups = self.groups(row_hashes)
        wire = iter(proof)
        branches = 0

        def outside(_offset, _width):
            value = next(wire, None)
            require(value is not None, "missing row sibling")
            return value

        def branch(left, right):
            nonlocal branches
            branches += 1
            return TreeHash.join(left, right)

        for cell, spans in groups.items():
            base = cell * width
            root = visit(width, spans, outside, lambda i: row_hashes[base + i], branch)
            require(root == self.cells[cell], "row does not match the installed prefix")
        require(next(wire, None) is None, "extra row sibling")
        return branches
