"""Wide pending-map backend for the existing single-child radix index.

The outer forwarding, queue, interval and checkpoint algorithms are reused.
The verifier selects its pending-map backend in code, never from wire data.
"""

from collections import Counter
from dataclasses import dataclass

import check_selective_buffer_tree as radix
from check_fusion_microtree import audit as audit_microtree
import wide_pending_buffer as wide


class Profile(wide.Profile):
    def __init__(self, word_bits, arity, fanout, packing):
        super().__init__(word_bits, arity, fanout, packing)
        self.shift = self.lane.bit_length()-1
        assert self.b*self.lane <= word_bits
        self.ordinal_word = sum(self.ordinal_mask << (slot*self.lane) for slot in range(self.b))


class Handles:
    """Compatibility lookup without an extra mutable key dictionary.

Iteration intentionally scans fields and is used only by the outer audit.
Current receive uses only membership and one-key lookup, via fusion search.
"""

    def __init__(self, pending):
        self.pending = pending

    def __contains__(self, key):
        return self.pending.tree.find(key) is not None

    def __getitem__(self, key):
        slot = self.pending.tree.find(key)
        if slot is None:
            raise KeyError(key)
        return slot

    def items(self):
        return ((field.key, field.slot) for field in self.pending.values if field.key is not None)

    def values(self):
        return (field.slot for field in self.pending.values if field.key is not None)


class Pending(wide.Pending):
    def __init__(self, profile, owner):
        super().__init__(profile, owner)
        self.handles = Handles(self)
        self.order = self.tree  # The outer algorithm reads only .count.

    def audit(self):
        fields = [None if field.key is None else (field.key, field.row) for field in self.values]
        expected = {field.key: (field.slot, field.row) for field in self.values if field.key is not None}
        audit_microtree(self.tree, fields, expected)
        assert len(self.free) == self.p.p-len(expected)
        header = self.checkpoints[-1][1]
        for slot, field in enumerate(self.values):
            code, ordinal = self.p.selected(header.selectors, slot)
            assert self.pages[header.pages[code].page].entries[ordinal] == field


class Node:
    def __init__(self, p, owner, level, lo, span, inherited):
        self.owner, self.level, self.lo, self.span = owner, level, lo, span
        self.pending, self.queues = Pending(p, owner), radix.Queues(p)
        self.children, initial = [None]*p.b, [None]*p.b
        self.highwater = 0
        if inherited is not None:
            self.children[0] = inherited.owner
            initial[0], self.highwater = inherited.ref, inherited.highwater
        self.directory = radix.Directory(p, owner, initial)
        self.ref = None


class Index(radix.Index):
    def __init__(self, word_bits, arity, b, t, profile=None):
        self.p = Profile(word_bits, arity, b, t) if profile is None else profile
        assert (self.p.micro.fusion.word.w, self.p.micro.fusion.word.k,
                self.p.b, self.p.t) == (word_bits, arity, b, t)
        self.bits = b.bit_length()-1
        self.spans, self.p.radix_shifts = [1], [0]
        while self.spans[-1] << self.bits < self.p.limit:
            self.spans.append(self.spans[-1] << self.bits)
            self.p.radix_shifts.append(self.p.radix_shifts[-1]+self.bits)
        self.p.radix_shifts = tuple(self.p.radix_shifts)
        self.ledger = wide.Ledger(self.p)
        self.nodes, self.headers, self.checkpoints = [], [], []
        self.events = Counter()
        self.rows = self.distinct = 0
        # These are the unchanged outer diagnostic's independent accounting
        # oracles, not auxiliary production state or query dependencies.
        self.origin_heights, self.moves, self.root_refs = [], Counter(), []
        self.source_slots, self.mixed_headers = [], set()
        self.mixed_witness = None
        self.root = self.new_node(0, 0, None)
        self.publish()

    def new_node(self, level, lo, inherited):
        node = Node(self.p, len(self.nodes), level, lo, self.spans[level], inherited)
        self.nodes.append(node)
        self.emit(node)
        self.events['nodes_created'] += 1
        return node

    def detach(self):
        return Archive(self.p, tuple(self.spans), tuple(self.headers),
                       tuple(node.pending.detach() for node in self.nodes),
                       tuple(node.directory.detach() for node in self.nodes), tuple(self.checkpoints))


@dataclass(frozen=True)
class Archive(radix.Archive):
    def prove(self, checkpoint, slot):
        cp = self.checkpoints[checkpoint][1]
        if slot >= cp.distinct:
            return radix.Proof(cp, ())
        ref, steps = cp.root, []
        for _ in range(cp.height+1):
            node = self.headers[ref.hid]
            local = self.pending[node.owner].query(node.pending_serial, slot)
            if local.answer is not None:
                steps.append(radix.Step(node, local, None))
                return radix.Proof(cp, tuple(steps))
            assert node.level > 0
            digit = (slot-node.lo) >> self.p.radix_shifts[node.level-1]
            opening = self.directories[node.owner].open(self.p, node.directory_serial, digit)
            steps.append(radix.Step(node, local, opening))
            ref = opening.field.child
            assert ref is not None
        raise AssertionError('missing pending assignment')


def verify(p, spans, root, slot, proof):
    return radix.verify(p, spans, root, slot, proof, pending_verifier=wide.verify)
