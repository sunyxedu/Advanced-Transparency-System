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


@dataclass
class Candidate:
    scale: int
    profile: tuple
    tree: Tree
    cursor: int = 0


class Producer:
    """Current mutable maps plus per-tick paths; no old path copies retained.

    An activated tree is transferred to the caller, not synchronously freed.
    It is still separate from the serving reference engine's archive/handles.
    """

    def __init__(self, context, profile_for_scale):
        self.context, self.policy = context, profile_for_scale
        self.slots = Tree(P.Grammar('slots', context))
        self.rows, self.count, self.next_scale, self.image = 0, 0, 4, None

    def state(self):
        import image_copy as I
        image = None if self.image is None else I.ImageState(
            self.image.scale, 3 * self.image.scale // 2, self.image.cursor,
            self.image.profile, self.image.tree.ref)
        return I.State(P.SlotState(self.rows, self.count, self.slots.capacity, self.slots.ref),
                       self.next_scale, image)

    def step(self, slot):
        import image_copy as I
        assert type(slot) is int and 0 <= slot <= self.count
        row, frames, activation, transferred = self.rows, [], None, None

        def emit(tag, tree, at):
            proof = tree.proof(at)
            frames.append(dict(tag=tag, data=proof))
            return proof['value']

        if slot == self.slots.capacity:
            self.slots.grow()
        old = emit(['slot-increment', row, slot], self.slots, slot)
        new = (row, 1 if old is None else old[1] + 1)
        self.slots.put(slot, new)
        self.rows += 1
        self.count += int(slot == self.count)
        if self.image is not None:
            image = self.image
            if slot < image.cursor:
                emit(['image-barrier', image.scale, row, slot], image.tree, slot)
                image.tree.put(slot, new)
            end = min(image.cursor + 4, 3 * image.scale // 2)
            while image.cursor < end:
                at = image.cursor
                if at < self.count:
                    value = emit(['slot-read', row, at], self.slots, at)
                    emit(['image-copy', image.scale, row, at], image.tree, at)
                    image.tree.put(at, value)
                image.cursor += 1
            if self.rows == 3 * image.scale // 2:
                activation = I.Activation(image.scale, self.rows, image.profile, image.tree.ref, self.rows)
                transferred, self.image = image.tree, None
        if self.rows == self.next_scale:
            profile = tuple(self.policy(self.next_scale))
            self.image = Candidate(self.next_scale, profile, Tree(P.Grammar('image', profile), 1 << profile[2]))
            self.next_scale *= 2
        return frames, I.statement(self.state(), activation), transferred
