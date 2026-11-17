"""Incremental two-arena retirement under the retained wide public index.

Each collector step handles one work item, directory digit or old cell.
Python table allocation and access are separate from these logical counts.
"""

from collections import deque
from dataclasses import dataclass

import cached_selective_index as base
import check_selective_retention as objects
import retained_cached_index as kept


Profile, Pin, Proof, Leaf = kept.Profile, kept.Pin, kept.Proof, kept.Leaf
Archive, Auditor, verify, checked_pin = kept.Archive, kept.Auditor, kept.verify, kept.checked_pin


@dataclass
class Cell:
    uid: int
    tag: bytes
    body: bytes
    coordinate: tuple | None
    mark: int = 0


class Store(kept.Store):
    def __init__(self, profile):
        super().__init__(profile)
        self.order = deque()
        self.old_order = deque()
        self.epoch = 0
        self.mode = 'idle'
        self.scanner = None
        self.phase_steps = 0
        self.phase_old = 0
        self.cut_objects = 0

    def _admit(self, hashed, obj):
        """Install both lookups before this object becomes a young reference."""
        if obj.coordinate is not None:
            old = self.young_entries.get(obj.coordinate) or self.frozen_entries.get(obj.coordinate)
            assert old is None or old.hashed == hashed
        self.young[hashed] = obj
        self.order.append(hashed)
        if obj.coordinate is not None:
            self.young_entries[obj.coordinate] = objects.EntryLocation(hashed, obj)

    def add(self, tag, body, hashed):
        if tag == b'selective-radix-checkpoint-v1':
            return
        self.work['body_emissions'] += 1
        obj = self.young.get(hashed)
        if obj is not None:
            assert (obj.tag, obj.body) == (tag, body)
            self.work['duplicate_hashes'] += 1
            return
        obj = self.frozen.get(hashed)
        if obj is None:
            assert hashed != self.p.nil
            coord = objects.coordinate(objects.entry(self.p, body)) if tag == b'entry' else None
            obj = Cell(self.next_uid, tag, body, coord)
            self.next_uid += 1
        else:
            assert (obj.tag, obj.body) == (tag, body)
            self.work['old_bodies_reemitted'] += 1
        self._admit(hashed, obj)
        self.work['allocated_objects'] += 1
        self.work['allocated_body_bytes'] += len(body)
        self.work['maximum_body_bytes'] = max(self.work['maximum_body_bytes'], len(body))

    def get(self, hashed, tag=None):
        self.work['object_reads'] += 1
        obj = self.young.get(hashed)
        if obj is None:
            if self.mode != 'mark':
                raise KeyError(hashed)
            obj = self.frozen[hashed]
        assert tag is None or tag == obj.tag
        return obj

    def entry_location(self, key):
        self.work['coordinate_reads'] += 1
        loc = self.young_entries.get(key)
        if loc is None:
            if self.mode != 'mark':
                raise KeyError(key)
            loc = self.frozen_entries[key]
        return loc

    def start_phase(self, roots):
        assert self.mode == 'idle' and self.scanner is None
        assert not self.frozen and not self.frozen_entries and not self.old_order
        self.freeze()
        self.old_order, self.order = self.order, deque()
        self.epoch += 1
        self.mode = 'mark'
        self.phase_old, self.phase_steps, self.cut_objects = len(self.frozen), 0, 0
        self.scanner = self._scan(tuple(roots))

    def _scan(self, roots):
        todo = deque(roots)
        while todo:
            hashed = todo.pop()
            if hashed == self.p.nil:
                yield 'trace_pop'
                continue
            obj = self.frozen[hashed]
            if obj.mark == self.epoch:
                yield 'trace_pop'
                continue
            obj.mark = self.epoch
            self.cut_objects += 1
            if hashed not in self.young:
                self._admit(hashed, obj)
                self.work['copied_cut_objects'] += 1
            if obj.tag == base.UPPER:
                h = objects.node_header(self.p, obj.body)
                todo.extend((h.pending_root, h.directory_root))
            elif obj.tag == b'long-directory-v1':
                directory = objects.long_header(self.p, obj.body)
                todo.extend(page.root for page in directory.pages)
                yield 'trace_pop'
                for digit in range(self.p.b):
                    if directory.present & (1 << digit):
                        code, ordinal = directory.selected(self.p, digit)
                        page = directory.pages[code]
                        location = self.frozen_entries['long', page.owner, page.page, ordinal]
                        field = objects.entry(self.p, location.obj.body)
                        assert ordinal < page.prefix and field.slot == digit and field.child is not None
                        todo.append(field.child.root)
                    yield 'directory_digit'
                continue
            else:
                todo.extend(self.children(obj))
            yield 'trace_pop'
        self.mode = 'sweep'
        while self.old_order:
            hashed = self.old_order.popleft()
            obj = self.frozen.pop(hashed)
            if obj.coordinate is not None:
                assert self.frozen_entries.pop(obj.coordinate).obj is obj
            yield 'retire_cell'
        assert not self.frozen and not self.frozen_entries
        self.frozen.clear()
        self.frozen_entries.clear()

    def advance(self, limit):
        assert self.scanner is not None and limit >= 0
        spent = 0
        while spent < limit and self.scanner is not None:
            kind = next(self.scanner, None)
            spent += 1
            self.phase_steps += 1
            if kind is None:
                self.scanner, self.mode = None, 'idle'
                self.work['completed_phases'] += 1
            else:
                self.work[kind] += 1
        return spent


class Retention(kept.Retention):
    rate = 128

    def __init__(self, writer):
        super().__init__(writer)
        self.peak_admissions = 0
        self.start_bound = self.since_start = 0
        self.last_spent = self.last_allowance = 0

    def _start(self, live):
        roots = [pin.root.root for pin in self.anchors.values()]
        if live:
            roots.append(self.writer.pin.root.root)
        self.store.start_phase(roots)
        self.work['captured_pins'] += len(roots)

    def boundary(self, allocations=0, force=False, live=True):
        assert self.writer is not None and self.writer.pending is None and live and not force
        self.peak_admissions = max(self.peak_admissions, allocations)
        bound = max(self.anchor_budget+self.image_budget(self.writer.pin), 8*self.peak_admissions)
        assert bound >= self.previous_budget
        self.previous_budget = bound
        self.last_spent = 0
        self.last_allowance = self.rate*allocations
        if self.store.mode == 'idle':
            if len(self.store.young) > 2*bound:
                assert len(self.store.young) <= 2*bound+allocations
                self.start_bound, self.since_start = bound, 0
                self._start(True)
                self.work['online_starts'] += 1
            return
        self.since_start += allocations
        self.last_spent = self.store.advance(self.last_allowance)
        self.work['online_steps'] += self.last_spent
        assert self.store.phase_steps <= 16*self.start_bound
        assert 8*(self.since_start-allocations) <= self.start_bound
        if self.store.mode == 'idle':
            assert self.store.cut_objects <= self.start_bound
            assert len(self.store.young) <= self.start_bound+self.since_start <= 2*bound
            self.work['online_completions'] += 1

    def detach(self):
        assert self.writer is not None and self.writer.pending is None
        self.final_pin = self.writer.pin
        # The explicit final export compacts only the accepted anchors. This
        # cost belongs to detach, never to an online update or publication.
        if self.store.mode != 'idle':
            self._drain()
        self._start(False)
        self._drain()
        assert len(self.store.young) <= self.anchor_budget
        self.writer = None

    def _drain(self):
        while self.store.mode != 'idle':
            self.work['offline_steps'] += self.store.advance(128)


class Writer(kept.Writer):
    store_type = Store

    def __init__(self, profile):
        kept.wide.Writer.__init__(self, profile)
        self.retention = Retention(self)
