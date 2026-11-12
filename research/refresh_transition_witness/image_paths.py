"""Current-slot and original empty-buffer image paths, from certified roots.

This diagnostic authenticates own stable-slot inputs; deriving those slots
from raw keys and scheduling the refresh worker are separate obligations.
"""

from dataclasses import dataclass

import transition as T


@dataclass(frozen=True)
class Ref:
    count: int
    root: str


class Grammar:
    def __init__(self, kind, context):
        T.require(kind in ('slots', 'image'))
        self.kind = kind
        if kind == 'image':
            self.context = T.validate_profile(context)
        else:
            T.require(type(context) is str)
            self.context = context

    def empty(self, lo, span):
        domain = 'empty' if self.kind == 'image' else 'slot-map-empty-v1'
        return Ref(0, T.digest(domain, self.context, lo, span))

    def leaf(self, slot, value):
        if value is None:
            return self.empty(slot, 1)
        row, count = value
        domain = 'leaf' if self.kind == 'image' else 'slot-map-leaf-v1'
        return Ref(count, T.digest(domain, self.context, slot, count, row))

    def parent(self, lo, span, left, right):
        count = left.count + right.count
        if not count:
            return self.empty(lo, span)
        if self.kind == 'slots':
            return Ref(count, T.digest('slot-map-node-v1', self.context, lo, span,
                                      count, [left.count, left.root], [right.count, right.root]))
        components = []
        for j, child in enumerate((left, right)):
            child_lo, child_span = lo + j * span // 2, span // 2
            empty_buffer = T.array_root([], ('buffer', self.context, child_lo, child_span))
            components.append([child.count, child.count, 0, empty_buffer, child.root, 0, '', ''])
        directory = T.array_root(components, ('directory', self.context, lo, span))
        return Ref(count, T.digest('node', self.context, lo, span, count, directory))


def value_from_wire(value, rows):
    if value is None:
        return None
    T.require(type(value) is list and len(value) == 2, 'invalid leaf value')
    row, count = value
    T.require(T.integer(row, 0, rows - 1) and T.integer(count, 1, row + 1), 'invalid leaf counters')
    return row, count


@dataclass(frozen=True)
class Path:
    value: tuple | None
    siblings: tuple

    def rebuild(self, grammar, slot, value):
        ref, lo, span = grammar.leaf(slot, value), slot, 1
        for sibling in self.siblings:
            right = bool(lo & span)
            lo -= span if right else 0
            span *= 2
            ref = grammar.parent(lo, span, sibling if right else ref, ref if right else sibling)
        return ref


def open_path(grammar, capacity, slot, expected, rows, proof):
    """Authenticate one old leaf; the caller derives any replacement itself."""
    T.require(type(capacity) is int and capacity > 0 and capacity & (capacity - 1) == 0)
    T.require(T.integer(slot, 0, capacity - 1) and type(rows) is int and rows >= 0)
    T.fields(proof, ('value', 'siblings'))
    height = capacity.bit_length() - 1
    T.require(type(proof['siblings']) is list and len(proof['siblings']) == height, 'wrong path length')
    value = value_from_wire(proof['value'], rows)
    siblings, lo, span = [], slot, 1
    count = 0 if value is None else value[1]
    for item in proof['siblings']:
        T.require(type(item) is list and len(item) == 2, 'invalid sibling')
        sibling_count, root = item
        T.require(T.integer(sibling_count, 0, rows) and T.is_digest(root), 'invalid sibling fields')
        sibling_lo = lo - span if lo & span else lo + span
        empty = grammar.empty(sibling_lo, span).root
        T.require((sibling_count == 0) == (root == empty), 'inconsistent empty sibling')
        count += sibling_count
        T.require(count <= rows, 'path count exceeds input count')
        siblings.append(Ref(sibling_count, root))
        lo -= span if lo & span else 0
        span *= 2
    path = Path(value, tuple(siblings))
    T.require(path.rebuild(grammar, slot, value) == expected, 'path does not match certified root')
    return path


@dataclass(frozen=True)
class SlotState:
    rows: int
    slots: int
    capacity: int
    ref: Ref

    @staticmethod
    def genesis(context):
        return SlotState(0, 0, 1, Grammar('slots', context).empty(0, 1))


def increment(context, state, slot, proof):
    """Return new state and old/new leaf values, without changing caller state."""
    T.require(T.integer(slot, 0, state.slots), 'own slot is not allocated or next')
    grammar = Grammar('slots', context)
    capacity, old = state.capacity, state.ref
    if slot == capacity:
        old = grammar.parent(0, 2 * capacity, old, grammar.empty(capacity, capacity))
        capacity *= 2
    path = open_path(grammar, capacity, slot, old, state.rows, proof)
    T.require((path.value is None) == (slot == state.slots), 'slot allocation disagrees with old value')
    new = (state.rows, 1 if path.value is None else path.value[1] + 1)
    ref = path.rebuild(grammar, slot, new)
    T.require(ref.count == state.rows + 1)
    result = SlotState(state.rows + 1, state.slots + int(slot == state.slots), capacity, ref)
    return result, path.value, new
