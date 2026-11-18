"""Linear-node honest archive for the query-local balance radix directory."""

from bisect import bisect_left
from dataclasses import dataclass

from balance_radix import Head, WritePath


@dataclass(slots=True)
class Edge:
    node: object
    child_state: bytes | Head


class SparseRow:
    def __init__(self, pairs=()):
        pairs = sorted(pairs, key=lambda pair: pair[0])
        self.slots = [slot for slot, _ in pairs]
        self.edges = [edge for _, edge in pairs]

    def __bool__(self):
        return bool(self.slots)

    def get(self, slot):
        i = bisect_left(self.slots, slot)
        return self.edges[i] if i < len(self.slots) and self.slots[i] == slot else None

    def set(self, slot, edge):
        i = bisect_left(self.slots, slot)
        if i < len(self.slots) and self.slots[i] == slot:
            self.edges[i] = edge
        else:
            self.slots.insert(i, slot)
            self.edges.insert(i, edge)


@dataclass(slots=True)
class Node:
    key: int  # A representative routed key for the compressed incoming edge.
    level: int
    state: bytes | Head
    children: SparseRow | None


class Directory:
    def __init__(self, layout):
        self.layout = layout
        self.root = Node(0, 0, layout.group.zero, SparseRow())

    def _unary(self, node, start):
        """Yield (level, digit, sole child state) upwards along one compressed edge."""
        value = node.state
        for level in reversed(range(start, node.level)):
            slot = self.layout.slot(node.key, level)
            yield level, slot, value
            value = self.layout.contribution(level, slot, value)

    def _lift(self, node, start):
        value = node.state
        for level in reversed(range(start, node.level)):
            value = self.layout.contribution(level, self.layout.slot(node.key, level), value)
        return value

    def _walk(self, key, full):
        layout = self.layout
        digits = layout.shifts(key)
        prior = [layout.group.zero] * (layout.depth-1) + [None]
        tables = []
        node = self.root
        while node.children:
            level = node.level
            if full:
                tables.append(tuple((j, edge.child_state) for j, edge in
                                    zip(node.children.slots, node.children.edges)
                                    if edge.child_state != layout.default(level)))
            edge = node.children.get(digits[level])
            if edge is None:
                break
            prior[level] = edge.child_state
            node = edge.node
            for pos, slot, child in reversed(list(self._unary(node, level+1))):
                if full:
                    tables.append(((slot, child),))
                if slot != digits[pos]:
                    return WritePath(tuple(prior[:-1]), prior[-1]), tuple(tables)
                prior[pos] = child
        return WritePath(tuple(prior[:-1]), prior[-1]), tuple(tables)

    def open(self, key):
        return self._walk(key, True)[1]

    def put(self, key, head):
        layout = self.layout
        prior, _ = self._walk(key, False)
        states = layout.update_states(self.root.state, key, prior, head)
        digits = layout.shifts(key)
        leaf = Node(key, layout.depth, head, None)
        node = self.root
        while True:
            level = node.level
            node.state = states[level]
            slot = digits[level]
            edge = node.children.get(slot)
            if edge is None:
                node.children.set(slot, Edge(leaf, states[level+1]))
                break
            child = edge.node
            difference = child.key ^ key
            split = layout.depth if not difference else layout.depth - 1 - (difference.bit_length()-1)//layout.bits
            if split < child.level:
                old_slot = layout.slot(child.key, split)
                branch = Node(key, split, states[split], SparseRow([
                    (old_slot, Edge(child, self._lift(child, split+1))),
                    (digits[split], Edge(leaf, states[split+1])),
                ]))
                node.children.set(slot, Edge(branch, states[level+1]))
                break
            edge.child_state = states[level+1]
            if child.children is None:
                child.state = head
                break
            node = child
        return prior
