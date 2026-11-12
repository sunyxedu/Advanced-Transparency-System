"""Mutable witness producer for the image diagnostic, never auditor state."""

from dataclasses import dataclass, field

import image_paths as P


@dataclass
class Node:
    lo: int
    span: int
    ref: P.Ref
    value: tuple | None = None
    children: list = field(default_factory=lambda: [None, None])


class Tree:
    def __init__(self, grammar, capacity=1):
        self.grammar, self.capacity, self.node = grammar, capacity, None
        self.nodes = 0

    def reference(self, node, lo, span):
        return self.grammar.empty(lo, span) if node is None else node.ref

    @property
    def ref(self):
        return self.reference(self.node, 0, self.capacity)

    def grow(self):
        old = self.ref
        if self.node is not None:
            self.node = Node(0, 2 * self.capacity,
                             self.grammar.parent(0, 2 * self.capacity, old,
                                                 self.grammar.empty(self.capacity, self.capacity)),
                             children=[self.node, None])
            self.nodes += 1
        self.capacity *= 2

    def proof(self, slot):
        assert 0 <= slot < self.capacity
        lo, span, node, siblings = 0, self.capacity, self.node, []
        while span > 1:
            span //= 2
            j = int(slot >= lo + span)
            other = None if node is None else node.children[1 - j]
            ref = self.reference(other, lo + (1 - j) * span, span)
            siblings.append([ref.count, ref.root])
            node = None if node is None else node.children[j]
            lo += j * span
        value = None if node is None else list(node.value)
        return dict(value=value, siblings=list(reversed(siblings)))

    def put(self, slot, value):
        assert 0 <= slot < self.capacity and value is not None
        lo, span, node, stack = 0, self.capacity, self.node, []
        while span > 1:
            if node is None:
                node = Node(lo, span, self.grammar.empty(lo, span))
                self.nodes += 1
            span //= 2
            j = int(slot >= lo + span)
            stack.append((node, j))
            lo += j * span
            node = node.children[j]
        if node is None:
            self.nodes += 1
            node = Node(lo, 1, self.grammar.empty(lo, 1))
        node.value, node.ref = tuple(value), self.grammar.leaf(slot, value)
        while stack:
            parent, j = stack.pop()
            parent.children[j] = node
            half = parent.span // 2
            refs = [self.reference(child, parent.lo + k * half, half)
                    for k, child in enumerate(parent.children)]
            parent.ref = self.grammar.parent(parent.lo, parent.span, *refs)
            node = parent
        self.node = node
