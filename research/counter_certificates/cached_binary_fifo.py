"""Charged current-node read cache over the ordinary binary FIFO index.

The expected word-map model is explicit; Python containers are diagnostics,
not a native worst-case implementation. Update effects are staged per changed
node and use bounded-reference rollback, never a whole-cache copy.
"""

from collections import Counter
from dataclasses import dataclass

import fifo_buffer_archive as fifo
import fifo_transition as transition


def valid_profile(profile, cut):
    assert type(profile) is fifo.Profile and profile.degree == 2 and profile.clamp == 0
    assert type(cut) is int and cut >= 0
    t = (profile.digest_bytes+profile.word_bytes-1)//profile.word_bytes
    assert (t+1)//2 <= profile.pack <= 2*t
    assert 2*profile.pack <= profile.threshold <= 4*profile.pack


@dataclass(frozen=True)
class Read:
    frames: tuple


def lower_path(head, slot):
    frames = []
    while head is not None:
        chunks, groups, chunk = [], [], head.chain
        while chunk is not None:
            chunks.append(chunk.body)
            groups.append(chunk.pairs)
            chunk = chunk.previous
        frames.append(fifo.Frame(head.body, None if head.directory is None else head.directory.body,
                                 tuple(chunks)))
        if head.height == 0:
            return head.last, Read(tuple(frames))
        for group in groups:
            for key, row in reversed(group):
                if key == slot:
                    return row, Read(tuple(frames))
        side = (slot-head.lo) >> (head.height-1)
        head = None if head.directory is None else head.directory.children[side]
    return None, Read(tuple(frames))


class Writer(transition.Writer):
    def __init__(self, profile, cut):
        valid_profile(profile, cut)
        super().__init__(profile)
        self.cut, self.maps, self.cache_work = cut, {}, Counter()

    def _receive(self, node, lo, height, pairs, root_call=False):
        node = super()._receive(node, lo, height, pairs, root_call)
        if height > self.cut:
            self.maps[(lo, height)] = dict(node.pending)
            self.cache_work['map_rebuild_pairs'] += len(node.pending)
            self.cache_work['map_rebuilds'] += 1
        return node

    def read_current(self, slot):
        assert not self.detached and fifo.natural(slot) and slot < self.slots
        node = self.root
        while node is not None and node.height > self.cut:
            self.cache_work['upper_read_nodes'] += 1
            row = self.maps[(node.lo, node.height)].get(slot)
            if row is not None:
                return row, Read(())
            side = (slot-node.lo) >> (node.height-1)
            node = node.children.get(side)
        return lower_path(None if node is None else node.header, slot)

    def detach(self):
        super().detach()
        self.maps = None


@dataclass(frozen=True)
class Cached:
    root: bytes
    header: transition.Header
    pending: tuple
    children: tuple
    latest: dict


class InjectedFailure(RuntimeError):
    pass


class Verifier:
    def __init__(self, profile, cut):
        valid_profile(profile, cut)
        self.pin = fifo.Pin(profile, 0, 0, 0, None)
        self.cut, self.cache, self.work, self.accepted = cut, {}, Counter(), 0

    def advance(self, slot, proof, fail_after=None):
        work, changes, plans, undo = Counter(), [], [], []
        try:
            assert type(proof) is transition.Update and proof.before == self.pin
            before, p = self.pin, self.pin.profile
            result = transition.compute(before, slot, proof.frames, work, changes)
            assert result == proof.after
            for change in changes:
                if change.level <= self.cut:
                    continue
                key = change.lo, change.level
                old = self.cache.get(key)
                if change.level > before.height:
                    assert old is None and change.lo == 0 and change.level == before.height+1
                    rows, children = (), (before.root, None)
                    assert change.old.length == 0
                elif change.old_root is None:
                    assert old is None
                    rows, children = (), (None, None)
                else:
                    assert old is not None and (old.root, old.header) == (change.old_root, change.old)
                    rows, children = old.pending, old.children
                assert len(rows) == change.old.length
                combined = rows+change.incoming
                work['staged_pair_copies'] += len(combined)
                if change.flushed:
                    assert rows == change.old_rows
                    rows, children = combined[p.threshold:], change.children
                else:
                    rows = combined
                assert len(rows) == change.new.length < p.threshold and len(children) == 2
                replacement = Cached(change.root, change.new, rows, children, dict(rows))
                plans.append((key, old, replacement))
                work['map_rebuild_pairs'] += len(rows)
                work['map_rebuilds'] += 1
            assert fail_after is None or type(fail_after) is int and 1 <= fail_after <= len(plans)
            for index, (key, old, replacement) in enumerate(plans, 1):
                undo.append((key, old))
                self.cache[key] = replacement
                if fail_after == index:
                    raise InjectedFailure('after a cached FIFO entry was installed')
            self.pin = result
            self.accepted += 1
            work['accepted'] += 1
            self.work.update(work)
            self.work['maximum_pending_entries'] = max(self.work['maximum_pending_entries'], len(plans))
            return True
        except (AssertionError, AttributeError, IndexError, KeyError, TypeError,
                ValueError, OverflowError, InjectedFailure):
            for key, old in reversed(undo):
                if old is None:
                    del self.cache[key]
                else:
                    self.cache[key] = old
            self.work.update(work)
            self.work['rejected'] += 1
            return False

    def read(self, slot, proof):
        work = Counter()
        try:
            p, pin = self.pin.profile, self.pin
            assert fifo.natural(slot) and slot < pin.slots
            assert type(proof) is Read and type(proof.frames) is tuple
            assert len(proof.frames) <= 1+min(self.cut, pin.height)
            lo, level, ceiling, expected = 0, pin.height, pin.rows-1, pin.root
            while level > self.cut and expected is not None:
                entry = self.cache[(lo, level)]
                work['upper_read_nodes'] += 1
                # These are trusted current links. Do not read/compare a whole
                # digest at every upper level merely to recheck private state.
                row = entry.latest.get(slot)
                if row is not None:
                    assert not proof.frames
                    self.work.update(work)
                    return row
                side = (slot-lo) >> (level-1)
                expected, ceiling = entry.children[side], entry.header.last
                lo, level = lo+(side << (level-1)), level-1
            cursor = 0
            while expected is not None:
                assert cursor < len(proof.frames)
                frame, cursor = proof.frames[cursor], cursor+1
                last, rows, children = fifo.decode_frame(p, frame, expected, lo, level, ceiling, work)
                if level == pin.height:
                    assert last == pin.rows-1
                work['lower_read_nodes'] += 1
                if level == 0:
                    assert slot == lo and cursor == len(proof.frames)
                    self.work.update(work)
                    return last
                for key, row in reversed(rows):
                    work['lower_pair_scans'] += 1
                    if key == slot:
                        assert cursor == len(proof.frames)
                        self.work.update(work)
                        return row
                side = (slot-lo) >> (level-1)
                expected, ceiling = (None if children is None else children[side]), last
                lo, level = lo+(side << (level-1)), level-1
            assert cursor == len(proof.frames)
            self.work.update(work)
            return None
        except (AssertionError, AttributeError, IndexError, KeyError, TypeError, ValueError, OverflowError):
            self.work.update(work)
            self.work['rejected_reads'] += 1
            return None

    def check_cache(self):
        p, pin = self.pin.profile, self.pin
        bound = sum((pin.slots+(1 << level)-1) >> level
                    for level in range(self.cut+1, pin.height+1))
        assert len(self.cache) <= bound
        pairs = 0
        for (lo, height), entry in self.cache.items():
            assert self.cut < height <= pin.height and lo % (1 << height) == 0 and lo < pin.slots
            assert len(entry.pending) == entry.header.length < p.threshold
            assert entry.latest == dict(entry.pending) and len(entry.children) == 2
            assert p.digest(transition.encode_header(p, lo, height, entry.header)) == entry.root
            if entry.header.directory is None:
                assert entry.children == (None, None)
            else:
                assert p.digest(transition.encode_directory(p, lo, height, entry.children)) == entry.header.directory
            pairs += len(entry.pending)
        return dict(nodes=len(self.cache), logical_node_bound=bound, pending_pairs=pairs,
                    pending_pair_capacity=p.threshold*len(self.cache), directory_slots=2*len(self.cache))
