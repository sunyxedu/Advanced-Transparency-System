"""Complete witness streams from a retained start and chronological data.

No historical local-update tape is an input. One old-tree opening may be
materialized; its O(D) bound uses the global, not interval-only, space budget.
The supplied chronological data must remain stable until this source closes.
"""

from dataclasses import dataclass

from .batch_openings import net_open
from .counted_history import require
from .semantic_batches import Update, public
from .snapshot_replay import Replay
from .streamed_witness_archive import prepare


class ReplayedUpdates:
    def __init__(self, data, arena, start, stop, name):
        self.data, self.arena, self.start, self.stop, self.name = data, arena, start, stop, name
        self.index, self.replay, self.closed = start.cut - 1, None, False
        self.generated = self.positions = 0

    def __len__(self):
        return len(self.data.rows.values) - 1

    def __getitem__(self, index):
        require(not self.closed and type(index) is int and index == self.index
                and index < self.stop.cut - 1, 'nonsequential replay update')
        if self.replay is None:
            self.replay = Replay(self.arena, self.start, self.name)
        row = self.data.rows.values[index + 1]
        _, cp, proof = self.replay.step(row.slot)
        self.index += 1
        self.generated += 1
        self.positions += len(proof)
        result = Update(public(cp), proof)
        if self.index == self.stop.cut - 1:
            require(public(cp) == self.stop, 'replayed endpoint mismatch')
            self.close()
        return result

    def close(self):
        if not self.closed:
            if self.replay is not None:
                self.replay.close()
            self.closed = True


@dataclass(frozen=True)
class InputView:
    boundaries: object
    raw: object
    rows: object
    parents: object
    net_bodies: object
    updates: object


@dataclass(frozen=True)
class ReplaySource:
    streams: object
    updates: ReplayedUpdates
    old_opening_positions: int

    def close(self):
        self.updates.close()


def open_source(data, first, last, arena, start, name='witness-replay'):
    require(type(first) is int and type(last) is int
            and 0 <= first <= last < len(data.boundaries), 'replay source boundaries')
    old, new = data.boundaries[first], data.boundaries[last]
    require(public(start) == old.net, 'replay source start')
    ancestors = []
    for slot in range(old.net.slots, new.net.slots):
        parent = data.parents[slot]
        require(type(parent) is int and 0 <= parent < slot, 'replay birth parent')
        ancestors.append(parent if parent < old.net.slots else ancestors[parent - old.net.slots])
    slots = set()
    for position in range(old.net.cut, new.net.cut):
        row = data.rows.values[position]
        if row.kind == 'event':
            slots.add(row.slot if row.slot < old.net.slots else ancestors[row.slot - old.net.slots])
    opening = net_open(arena, start, tuple(sorted(slots)))
    catalogue = {item.body.root(): item for item in opening if item.body is not None}
    updates = ReplayedUpdates(data, arena, start, new.net, name)
    view = InputView(data.boundaries, data.raw, data.rows, data.parents, catalogue, updates)
    return ReplaySource(prepare(view, first, last), updates, len(opening))
