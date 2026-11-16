"""Growing digest array with exact lower proofs and a charged upper cache.

Diagnostic only: current cached pages are pruned, while the provider's direct
archive retains every version. No raw-source audit, signature, native wire
codec, durable transaction, or performance claim is supplied here.
"""

from collections import Counter
from dataclasses import dataclass
import struct

import selector_transition as local
from check_skew_page_authentication import PositionProof, verify_position


class Config:
    def __init__(self, context, degree, word_bits=24):
        assert local.hash_value(context)
        assert type(degree) is int and degree in (2, 4, 8, 16)
        assert type(word_bits) is int and 2 <= word_bits <= 56
        self.b, self.w, self.limit = degree, word_bits, (1 << word_bits)-1
        self.bits = degree.bit_length()-1
        framed = local.digest(b'cached-radix-profile', context+local.uints(degree, word_bits))
        self.local = local.Profile(framed, degree)
        self.max_height = (word_bits+self.bits-1)//self.bits
        self.spans = tuple(degree**level for level in range(self.max_height+1))
        self.empties = (local.ZERO,)+tuple(local.digest(
            b'cached-radix-empty', framed+local.uints(level))
            for level in range(1, self.max_height+1))

    def height(self, length):
        assert type(length) is int and 0 <= length <= self.limit
        return max(1, ((max(0, length-1)).bit_length()+self.bits-1)//self.bits)

    def node_id(self, level, group):
        assert type(level) is int and 1 <= level <= self.max_height < 64
        assert type(group) is int and 0 <= group <= self.limit
        result = (group << 6)+level
        assert local.word(result)
        return result

    def coordinate(self, level, slot):
        return slot//self.spans[level], (slot//self.spans[level-1]) % self.b

    def empty(self, level):
        return self.empties[level]

    def fresh(self, before, level, group):
        return level > before.height or group*self.spans[level] >= before.length

    def make_node(self, before, level, group):
        values = [self.empty(level-1)]*self.b
        if level > before.height:
            assert level == before.height+1 and group == 0
            values[0] = before.root
        return local.Writer(self.local, self.node_id(level, group), values)

    def old_external(self, before, level, node, fresh):
        if level > before.height:
            return before.root
        return self.empty(level) if fresh else node.root


@dataclass(frozen=True)
class Snapshot:
    length: int
    writes: int
    height: int
    root: bytes

    def identity(self, config):
        return local.digest(b'cached-radix-snapshot', config.local.context+
                            local.uints(self.length, self.writes, self.height)+self.root)


def valid_snapshot(config, state):
    assert type(state) is Snapshot
    assert all(type(x) is int for x in (state.length, state.writes, state.height))
    assert 0 <= state.length <= state.writes <= config.limit
    assert state.height == config.height(state.length) and local.hash_value(state.root)
    if state.length == 0:
        assert state.writes == 0 and state.root == config.empty(1)


@dataclass(frozen=True)
class Update:
    before: Snapshot
    after: Snapshot
    lower: tuple


@dataclass(frozen=True)
class Opening:
    header: local.Header
    entry: local.Entry
    position: PositionProof


@dataclass(frozen=True)
class Read:
    lower: tuple


def open_field(config, level, slot, opening):
    """Authenticate a self-rooted field; the caller must connect its root."""
    assert type(opening) is Opening and type(opening.header) is local.Header
    group, digit = config.coordinate(level, slot)
    header = opening.header
    root = header.commitment()
    local.valid_header(config.local, config.node_id(level, group), root, header)
    local.valid_entry(config.local, header, opening.entry)
    assert (opening.entry.ordinal, opening.entry.slot) == (header.selected(digit), digit)
    p = opening.position
    assert type(p) is PositionProof and type(p.lists) is tuple and type(p.trees) is tuple
    assert len(p.lists)+len(p.trees) <= 2*(header.prefix+1).bit_length()+2
    assert all(type(body) is bytes for body in p.lists+p.trees)
    assert verify_position(header.root, header.prefix, opening.entry.ordinal, opening.entry, p)
    return opening.entry.value, root


class Archive:
    def __init__(self, config):
        self.config, self.objects = config, {}

    def remember(self, node):
        previous = self.objects.get(node.root)
        assert previous is None or previous[0] == node.current
        self.objects[node.root] = (node.current, node.pages[-1])

    @staticmethod
    def opening(header, page, digit):
        ordinal = header.selected(digit)
        return Opening(header, page.entries[ordinal], page.prove(header.prefix, ordinal))

    def prove(self, state, slot):
        valid_snapshot(self.config, state)
        assert type(slot) is int and 0 <= slot < state.length
        root, path = state.root, []
        for level in range(state.height, 0, -1):
            group, digit = self.config.coordinate(level, slot)
            header, page = self.objects[root]
            assert header.node == self.config.node_id(level, group)
            opening = self.opening(header, page, digit)
            path.append(opening)
            root = opening.entry.value
        return Read(tuple(reversed(path)))


def verify_read(config, state, slot, proof):
    try:
        valid_snapshot(config, state)
        assert type(slot) is int and 0 <= slot < state.length
        assert type(proof) is Read and type(proof.lower) is tuple and len(proof.lower) == state.height
        previous, value = None, None
        for level, opening in enumerate(proof.lower, 1):
            child, root = open_field(config, level, slot, opening)
            if previous is None:
                value = child
            else:
                assert child == previous
            previous = root
        assert previous == state.root
        return value
    except (AssertionError, AttributeError, IndexError, KeyError, TypeError,
            ValueError, OverflowError, struct.error):
        return None


class Writer:
    def __init__(self, config):
        self.config = config
        self.state = Snapshot(0, 0, 1, config.empty(1))
        self.nodes, self.archive = {}, Archive(config)
        self.states, self.stats = [self.state], Counter()

    def assign(self, slot, value, cut):
        c, before = self.config, self.state
        assert self.nodes is not None
        assert type(cut) is int and cut >= 0
        assert type(slot) is int and 0 <= slot <= before.length and local.hash_value(value)
        assert before.writes < c.limit
        length = before.length+int(slot == before.length)
        height = c.height(length)
        lower, previous, new_child, old_value = [], None, value, None
        for level in range(1, height+1):
            group, digit = c.coordinate(level, slot)
            nid = c.node_id(level, group)
            fresh = c.fresh(before, level, group)
            assert fresh == (nid not in self.nodes)
            if fresh:
                self.nodes[nid] = c.make_node(before, level, group)
                self.stats['initialized_field_slots'] += c.b
            node = self.nodes[nid]
            child = node.value(digit)
            if previous is None:
                old_value = child
            else:
                assert child == previous
            previous = c.old_external(before, level, node, fresh)
            emit = level <= cut and not fresh
            proof = node.set(digit, new_child, prove=emit)
            if level <= cut:
                lower.append(proof)
                self.stats['lower_steps'] += 1
                self.stats['proof_body_bytes'] += 0 if proof is None else proof.body_bytes()
            self.archive.remember(node)
            new_child = node.root
            self.stats['path_changes'] += 1
        assert previous == before.root
        assert slot < before.length or old_value == local.ZERO
        after = Snapshot(length, before.writes+1, height, new_child)
        valid_snapshot(c, after)
        self.state = after
        self.states.append(after)
        self.stats['assignments'] += 1
        return Update(before, after, tuple(lower))

    def read_current(self, slot, cut):
        c = self.config
        assert self.nodes is not None and type(cut) is int and cut >= 0
        assert type(slot) is int and 0 <= slot < self.state.length
        path = []
        for level in range(1, min(cut, self.state.height)+1):
            group, digit = c.coordinate(level, slot)
            node = self.nodes[c.node_id(level, group)]
            path.append(self.archive.opening(node.current, node.pages[-1], digit))
        return Read(tuple(path))

    def detach(self):
        self.nodes = None


class InjectedFailure(RuntimeError):
    pass


class Auditor:
    def __init__(self, config, cut):
        assert type(cut) is int and cut >= 0
        self.config, self.cut = config, cut
        self.state = Snapshot(0, 0, 1, config.empty(1))
        self.cache, self.stats = {}, Counter()

    def advance(self, slot, value, proof, expected_old=None, fail_after=None):
        undo = []
        self.stats['attempts'] += 1
        try:
            c, before = self.config, self.state
            assert type(proof) is Update and proof.before == before
            valid_snapshot(c, proof.before)
            valid_snapshot(c, proof.after)
            assert type(slot) is int and 0 <= slot <= before.length and local.hash_value(value)
            assert before.writes < c.limit
            assert expected_old is None or local.hash_value(expected_old)
            length = before.length+int(slot == before.length)
            height = c.height(length)
            assert (proof.after.length, proof.after.writes, proof.after.height) == (length, before.writes+1, height)
            depth = min(self.cut, height)
            assert type(proof.lower) is tuple and len(proof.lower) == depth
            previous, new_child, old_value, plans = None, value, None, []
            for level in range(1, height+1):
                group, digit = c.coordinate(level, slot)
                nid = c.node_id(level, group)
                fresh = c.fresh(before, level, group)
                if level <= depth:
                    step = proof.lower[level-1]
                    if fresh:
                        assert step is None
                        node = c.make_node(before, level, group)
                        child = node.value(digit)
                        old_root = c.old_external(before, level, node, True)
                        node.set(digit, new_child, prove=False, retain=False)
                        next_root = node.root
                    else:
                        assert type(step) is local.Proof and type(step.old) is local.Header
                        old_root = step.old.commitment()
                        result = local.transition(c.local, nid, old_root, digit, new_child, step)
                        assert result is not None
                        child, header = result
                        next_root = header.commitment()
                else:
                    assert fresh == (nid not in self.cache)
                    node = c.make_node(before, level, group) if fresh else self.cache[nid]
                    assert node.node == nid and node.profile == c.local
                    child = node.value(digit)
                    old_root = c.old_external(before, level, node, fresh)
                    prepared = node.prepare(digit, new_child)
                    next_root = prepared.root
                    plans.append((nid, node, prepared, fresh))
                if previous is None:
                    old_value = child
                else:
                    assert child == previous
                previous, new_child = old_root, next_root
            assert previous == before.root and new_child == proof.after.root
            assert slot < before.length or old_value == local.ZERO
            assert expected_old is None or old_value == expected_old
            assert fail_after is None or type(fail_after) is int and 1 <= fail_after <= len(plans)
            for index, (nid, node, prepared, fresh) in enumerate(plans, 1):
                token = node.undo_token()
                undo.append((nid, node, token, fresh))
                if fresh:
                    self.cache[nid] = node
                node.commit(prepared, retain=False)
                if fail_after == index:
                    raise InjectedFailure('after cached-node commit')
            self.state = proof.after
            self.stats['accepted'] += 1
            self.stats['lower_steps'] += depth
            self.stats['cached_edits'] += len(plans)
            self.stats['fresh_cached_nodes'] += sum(int(p[3]) for p in plans)
            self.stats['maximum_undo_nodes'] = max(self.stats['maximum_undo_nodes'], len(undo))
            return old_value
        except (AssertionError, AttributeError, IndexError, KeyError, TypeError,
                ValueError, OverflowError, struct.error, InjectedFailure):
            for nid, node, token, fresh in reversed(undo):
                if fresh:
                    del self.cache[nid]
                else:
                    node.restore(token)
            self.stats['rejected'] += 1
            return None

    def read(self, slot, proof):
        try:
            c, state = self.config, self.state
            assert type(slot) is int and 0 <= slot < state.length
            depth = min(self.cut, state.height)
            assert type(proof) is Read and type(proof.lower) is tuple and len(proof.lower) == depth
            previous, value = None, None
            for level in range(1, state.height+1):
                if level <= depth:
                    child, root = open_field(c, level, slot, proof.lower[level-1])
                else:
                    group, digit = c.coordinate(level, slot)
                    node = self.cache[c.node_id(level, group)]
                    assert node.node == c.node_id(level, group) and node.profile == c.local
                    child, root = node.value(digit), node.root
                if previous is None:
                    value = child
                else:
                    assert child == previous
                previous = root
            assert previous == state.root
            return value
        except (AssertionError, AttributeError, IndexError, KeyError, TypeError,
                ValueError, OverflowError, struct.error):
            return None

    def check_cache(self):
        c, state = self.config, self.state
        expected = sum((state.length+c.spans[level]-1)//c.spans[level]
                       for level in range(self.cut+1, state.height+1))
        assert len(self.cache) == expected
        entries = 0
        for nid, node in self.cache.items():
            level, group = nid % 64, nid >> 6
            assert self.cut < level <= state.height and group*c.spans[level] < state.length
            assert node.node == nid and len(node.pages) == len(node.headers) == 1
            page = node.pages[0]
            assert c.b <= len(page.entries) <= 2*c.b
            assert len(page.heads) == len(page.entries)+1 and page.nodes == 2*len(page.entries)
            assert node.current.prefix == len(page.entries) and node.current.commitment() == node.root
            entries += len(page.entries)
        assert entries <= 2*c.b*expected
        return dict(nodes=expected, field_capacity=c.b*expected, actual_entries=entries)
