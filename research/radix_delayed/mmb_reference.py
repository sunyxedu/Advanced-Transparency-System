"""Exact ordered-tree screen; no cryptography or timing claims.

The reference topology is Cevallos--Hambrock--Stewart MMB (2025).
Implicit perfect trees let the screen inspect very large integer endpoints.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import unittest


@dataclass(frozen=True)
class Node:
    start: int
    size: int
    height: int | None
    left: Node | None = None
    right: Node | None = None

    def children(self) -> tuple[Node, Node]:
        assert self.size > 1
        if self.height is not None:
            assert self.height > 0
            h = self.height - 1
            return perfect(self.start, h), perfect(self.start + (1 << h), h)
        assert self.left is not None and self.right is not None
        return self.left, self.right


def perfect(start: int, height: int) -> Node:
    assert start >= 0 and height >= 0
    return Node(start, 1 << height, height)


def join(left: Node, right: Node) -> Node:
    assert left.start + left.size == right.start
    if left.height is not None and left.height == right.height:
        return perfect(left.start, left.height + 1)
    return Node(left.start, left.size + right.size, None, left, right)


def fold(nodes: list[Node]) -> Node:
    assert nodes
    result = nodes[0]
    for node in nodes[1:]:
        result = join(result, node)
    return result


def peaks_formula(n: int) -> list[tuple[int, Node]]:
    """Published MMB peak-height formula; left to right."""
    assert n > 0
    t = (n + 1).bit_length() - 1
    start = 0
    peaks = []
    for j in reversed(range(t)):
        height = j + (((n + 1) >> j) & 1)
        node = perfect(start, height)
        peaks.append((height, node))
        start += node.size
    assert start == n
    return peaks


def append_scan(peaks: list[tuple[int, Node]], leaf: Node):
    """Independent one-rightmost-pair-at-a-time reference.

    Returns first changed old peak index, and merged children's height.
    No closed-form arithmetic is used to select the merge.
    """
    changed = len(peaks)
    peaks.append((0, leaf))
    for i in reversed(range(1, len(peaks))):
        if peaks[i - 1][0] == peaks[i][0]:
            height = peaks[i][0]
            peaks[i - 1:i + 1] = [(height + 1, join(peaks[i - 1][1], peaks[i][1]))]
            return i - 1, height
    return changed, None


def bag(peaks: list[tuple[int, Node]]) -> Node:
    """Published two bagging layers, omitting unary nodes."""
    assert peaks
    ranges = []
    current = [peaks[0][1]]
    for i in range(1, len(peaks)):
        split = (peaks[i - 1][0] - peaks[i][0] == 2
                 or (i > 1 and peaks[i - 2][0] == peaks[i - 1][0]))
        if split:
            ranges.append(fold(current))
            current = []
        current.append(peaks[i][1])
    ranges.append(fold(current))
    return fold(ranges)


def reference(n: int) -> Node:
    return bag(peaks_formula(n))


def explicit_tree(node: Node):
    if node.size == 1:
        return node.start
    left, right = node.children()
    return explicit_tree(left), explicit_tree(right)

