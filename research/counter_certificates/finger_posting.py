"""Strict, append-only Hinze–Paterson finger trees over original positional posting references."""

from dataclasses import dataclass

import nested_postings as native
import nested_terminal as terminal
from packed_digit_runs import require


@dataclass(frozen=True, slots=True)
class Finger:
    left: object
    middle: object
    right: tuple
    node: object


@dataclass(frozen=True, slots=True)
class Part:
    history: object
    item: object


class Archive:
    """All binary joins are the original typed NPJOIN01; the new bracket and its outer one-group wrapper are explicit."""
    def __init__(self):
        self.tree = None
        self.joins = self.leaves = self.maximum = 0

    def join(self, a, b):
        self.joins += 1
        return native.Node.branch(a, b)

    def digit(self, values):
        if len(values) == 1:
            return values[0]
        if len(values) == 2:
            return self.join(values[0], values[1])
        if len(values) == 3:
            return self.join(self.join(values[0], values[1]), values[2])
        return self.join(self.join(values[0], values[1]), self.join(values[2], values[3]))

    def deep(self, left, middle, right):
        tail = self.digit(right)
        if middle is not None:
            tail = self.join(middle.node, tail)
        return Finger(left, middle, right, self.join(left, tail))

    def push(self, tree, element):
        if tree is None:
            return Finger(None, None, (), element)
        if tree.left is None:
            return self.deep(tree.node, None, (element,))
        suffix = tree.right
        if len(suffix) < 4:
            return self.deep(tree.left, tree.middle, (*suffix, element))
        carry = self.digit(suffix[:3])
        return self.deep(tree.left, self.push(tree.middle, carry), (suffix[3], element))

    def append(self, p, original_leaf):
        self.append_node(native.Node.single(p, original_leaf))

    def append_node(self, node):
        require(self.tree is None or self.tree.node.ref.last < node.ref.first, "non-chronological posting")
        before = self.joins
        self.tree = self.push(self.tree, node)
        self.leaves += 1
        self.maximum = max(self.maximum, self.joins - before)

    def part(self):
        node = self.tree.node
        return Part(node, terminal.one(node.ref))


def cost(node, lo, hi, latest):
    """Count the actual fork descriptions and output positions of the existing old raw query verifier."""
    require(0 <= lo <= hi and type(latest) is bool, "invalid original time window")
    pending = [node] if node is not None and lo != hi else []
    forks, hits = 0, []
    while pending:
        item = pending.pop()
        if item.ref.last < lo or item.ref.first >= hi:
            continue
        if item.children is None:
            hits.append(item.ref.first)
        else:
            forks += 1
            left, right = item.children
            if latest:
                pending.append(right if right.ref.first < hi else left)
            else:
                pending.extend((right, left))
    return forks, hits
