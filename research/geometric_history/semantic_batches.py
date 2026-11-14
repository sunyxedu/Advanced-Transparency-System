"""Touched-state raw batch relation and original-root counted histories.

The verifier has no old producer dictionary. It replays ALL new raw bytes
using a fixed example mapper, shared old net/row openings, and gap hints.
This is a fixed-profile finite relation, not a SNARK or production CT codec.
The reference producer rebuilds chronological trees; Python sorted-list
insertions do not implement the theoretical balanced-dictionary bound.
"""

from bisect import bisect_left
from dataclasses import dataclass, replace

from .batch_openings import (extend_root, net_open, net_read, peak_frontier,
                             tree_open, tree_read)
from .buffered_anchors import Checkpoint as NetCheckpoint
from .buffered_transition import Producer as NetProducer, verify_update
from .counted_history import (ReferenceSource, Returned, Row, build_tree, chain,
                              empty_head, key_for, labels_for, leaf_hash, require)


@dataclass(frozen=True)
class Checkpoint:
    context: str
    raw_count: int
    raw_root: str
    row_root: str
    net: NetCheckpoint


@dataclass(frozen=True)
class Update:
    new: NetCheckpoint
    proof: tuple


@dataclass(frozen=True)
class Batch:
    hints: tuple = ()
    old_net: tuple = ()
    old_rows: tuple = ()
    raw_frontier: tuple = ()
    row_frontier: tuple = ()
    updates: tuple = ()


def projected(records):
    require(type(records) is tuple and all(type(r) is bytes for r in records),
            'raw batch type')
    return tuple(tuple([-1] + sorted({key_for(x) for x in labels_for(raw)}))
                 for raw in records)


def public(net):
    return replace(net, handle=None)


def verify_batch(old, new, records, packet):
    require(type(old) is Checkpoint and type(new) is Checkpoint and type(packet) is Batch,
            'batch shape')
    require(old.context == new.context and old.net.handle is None
            and new.net.handle is None, 'context/public roots')
    projected_keys = projected(records)
    if not records:
        require(old == new and packet == Batch(), 'empty batch')
        return (), dict(old_slots=0, distinct_keys=0, net_read_hashes=0,
                        row_read_hashes=0, append_hashes=0, updates=0,
                        forwards=0, update_positions=0)
    keys = sorted({k for group in projected_keys for k in group})
    require(type(packet.hints) is tuple and len(packet.hints) == len(keys)
            and all(type(s) is int and 0 <= s < old.net.slots for s in packet.hints),
            'hint framing')
    slots = tuple(sorted(set(packet.hints)))
    positions, reads = net_read(old.net, slots, packet.old_net)
    require(all(type(p) is int for p in positions), 'unassigned old slot')
    indices = tuple(sorted(set(positions)))
    rows, row_hashes = tree_read(old.context, 'row', old.row_root,
                               old.net.cut, indices, packet.old_rows)
    by_position = dict(zip(indices, rows))
    by_slot, current = {}, {}
    for slot, position in zip(slots, positions):
        row = by_position[position]
        require(type(row) is Row and row.position == position and row.slot == slot,
                'old slot/row binding')
        require(row.key not in current, 'duplicate old key')
        by_slot[slot], current[row.key] = row, row
    for key, slot in zip(keys, packet.hints):
        row = by_slot[slot]
        require(row.key == key or row.key < key and
                (row.successor is None or key < row.successor), 'old key/gap')
    require(type(packet.updates) is tuple, 'update framing')
    ordered = sorted(current)
    generated, net, allocated = [], old.net, old.net.slots
    work = dict(old_slots=len(slots), distinct_keys=len(keys),
                net_read_hashes=reads['hashes'], row_read_hashes=row_hashes,
                read_positions=reads['positions'], read_query_visits=reads['query_visits'],
                append_hashes=0, updates=0, forwards=0, update_positions=0)

    def emit(row):
        nonlocal net
        at = len(generated)
        require(at < len(packet.updates) and type(packet.updates[at]) is Update,
                'missing update')
        update = packet.updates[at]
        require(update.new.handle is None, 'private update handle')
        checked = verify_update(net, row.slot, update.new, update.proof)
        work['forwards'] += checked.forwards
        work['update_positions'] += checked.positions
        work['updates'] += 1
        net = update.new
        generated.append(row)

    for offset, (raw, group) in enumerate(zip(records, projected_keys)):
        raw_index = old.raw_count + offset
        value = leaf_hash(old.context, 'raw', raw.hex())
        for key in group:
            point = bisect_left(ordered, key)
            fresh = point == len(ordered) or ordered[point] != key
            if fresh:
                require(point > 0, 'missing old gap predecessor')
                predecessor = current[ordered[point - 1]]
                require(predecessor.key < key and
                        (predecessor.successor is None or key < predecessor.successor),
                        'current insertion gap')
                slot, count = allocated, 1
                previous, successor = empty_head(old.context, key), predecessor.successor
            else:
                prior = current[key]
                slot, count = prior.slot, prior.count + 1
                previous, successor = prior.head, prior.successor
            position = old.net.cut + len(generated)
            row = Row(position, 'event', int(key >= 0), key, slot, successor,
                      raw_index, count, previous,
                      chain(old.context, key, count, previous, position, raw_index, value),
                      value)
            emit(row)
            current[key] = row
            if fresh:
                allocated += 1
                ordered.insert(point, key)
                repaired = replace(predecessor, position=old.net.cut + len(generated),
                                   kind='repair', successor=key)
                emit(repaired)
                current[predecessor.key] = repaired
    require(len(generated) == len(packet.updates), 'extra updates')
    raw_count, raw_root, a = extend_root(old.context, 'raw', old.raw_count,
                                        old.raw_root, packet.raw_frontier,
                                        (raw.hex() for raw in records))
    row_count, row_root, b = extend_root(old.context, 'row', old.net.cut,
                                        old.row_root, packet.row_frontier, generated)
    work['append_hashes'] = a + b
    require(new == Checkpoint(old.context, raw_count, raw_root, row_root, net)
            and row_count == net.cut and allocated == net.slots, 'new checkpoint')
    return tuple(generated), work


class Producer:
    """Independent full-state source replay supplies the sparse proof advice."""

    def __init__(self, context='semantic-batch', width=12, budget=96):
        self.source = ReferenceSource(context + '/comma-prefix-mapper-v1', 4)
        self.net = NetProducer(width, budget)
        self.net.step(0)  # Public genesis row, in sentinel slot zero.
        self.refresh()

    def refresh(self):
        s = self.source
        self.raw_tree = build_tree(s.context, 'raw', [raw.hex() for raw in s.records])
        self.row_tree = build_tree(s.context, 'row', s.rows)
        self.checkpoint = Checkpoint(s.context, len(s.records), self.raw_tree.root,
                                     self.row_tree.root, public(self.net.checkpoint))

    def batch(self, records):
        old = self.checkpoint
        groups = projected(records)
        if not records:
            return old, old, Batch()
        keys = sorted({key for group in groups for key in group})
        current = self.source.current
        hinted = [current[key] if key in current else
                  current[max(k for k in current if k < key)] for key in keys]
        slots = tuple(sorted({row.slot for row in hinted}))
        indices = tuple(sorted({row.position for row in hinted}))
        old_net = net_open(self.net.arena, self.net.checkpoint, slots)
        old_rows = tree_open(self.row_tree, indices)
        raw_frontier, row_frontier = peak_frontier(self.raw_tree), peak_frontier(self.row_tree)
        for raw in records:
            self.source.append(raw)
        updates = []
        for row in self.source.rows[old.net.cut:]:
            _, new, proof = self.net.step(row.slot)
            updates.append(Update(public(new), proof))
        self.refresh()
        packet = Batch(tuple(row.slot for row in hinted), old_net, old_rows,
                       raw_frontier, row_frontier, tuple(updates))
        return old, self.checkpoint, packet


@dataclass(frozen=True)
class History:
    slot: int
    net: tuple
    rows: tuple
    lower: int | None
    upper: int | None
    successor: int | None
    returned: tuple


def history(producer, key, start, stop):
    cp, source = producer.checkpoint, producer.source
    require(key >= 0 and 0 <= start <= stop <= cp.raw_count, 'query scope')
    current = source.current
    owner = current[key] if key in current else current[max(k for k in current if k < key)]
    net = net_open(producer.net.arena, producer.net.checkpoint, (owner.slot,))
    postings = source.postings.get(key, [])
    raws = [row.raw for row in postings]
    low, high = bisect_left(raws, start), bisect_left(raws, stop)
    lower = postings[low - 1].position if low else None
    upper = postings[high - 1].position if high else None
    successor = postings[high].position if high < len(postings) else None
    indices = tuple(sorted({owner.position} | {p for p in (lower, upper, successor)
                                              if p is not None}))
    rows = tree_open(producer.row_tree, indices)
    returned = tuple(Returned(row.position, row.raw, source.records[row.raw])
                     for row in postings[low:high])
    return History(owner.slot, net, rows, lower, upper, successor, returned)


def verify_history(cp, key, start, stop, packet):
    require(type(packet) is History and type(key) is int and key >= 0
            and 0 <= start <= stop <= cp.raw_count, 'query scope')
    positions, _ = net_read(cp.net, (packet.slot,), packet.net)
    require(type(positions[0]) is int, 'missing current slot')
    pointers = (packet.lower, packet.upper, packet.successor)
    require(all(p is None or type(p) is int and 0 <= p < cp.net.cut for p in pointers),
            'boundary coordinates')
    indices = tuple(sorted({positions[0]} | {p for p in pointers if p is not None}))
    opened, _ = tree_read(cp.context, 'row', cp.row_root, cp.net.cut, indices, packet.rows)
    rows = dict(zip(indices, opened))
    require(all(type(r) is Row and r.position == p for p, r in rows.items()), 'row coordinates')
    latest = rows[positions[0]]
    require(latest.slot == packet.slot, 'query slot')
    require(type(packet.returned) is tuple, 'output framing')
    if latest.key != key:
        require(latest.key < key and (latest.successor is None or key < latest.successor),
                'query gap')
        require(pointers == (None, None, None) and not packet.returned, 'absent payload')
        return None, ()

    def event(pointer):
        if pointer is None:
            return None
        row = rows[pointer]
        require(row.kind == 'event' and row.tag == 1 and row.key == key
                and 0 <= row.raw < cp.raw_count and row.count >= 1, 'Event boundary')
        require(row.head == chain(cp.context, key, row.count, row.previous,
                                  row.position, row.raw, row.value), 'boundary head')
        return row

    lower, upper, successor = map(event, pointers)
    low, high = (lower.count if lower else 0), (upper.count if upper else 0)
    require(0 <= low <= high <= latest.count and latest.count >= 1, 'count interval')
    require(lower is None or lower.raw < start, 'lower cutoff')
    require(upper is None or upper.raw < stop, 'upper cutoff')
    if high == latest.count:
        require(upper is not None and successor is None
                and (upper.head, upper.raw, upper.value) ==
                    (latest.head, latest.raw, latest.value), 'terminal head')
    else:
        require(successor is not None and successor.count == high + 1
                and successor.raw >= stop, 'adjacent upper boundary')
    require(len(packet.returned) == high - low, 'output count')
    head = lower.head if lower else empty_head(cp.context, key)
    previous_position = lower.position if lower else -1
    previous_raw = lower.raw if lower else -1
    for count, item in enumerate(packet.returned, low + 1):
        require(type(item) is Returned and type(item.payload) is bytes
                and previous_position < item.position < cp.net.cut
                and previous_raw < item.raw and start <= item.raw < stop, 'output order/range')
        head = chain(cp.context, key, count, head, item.position, item.raw,
                     leaf_hash(cp.context, 'raw', item.payload.hex()))
        previous_position, previous_raw = item.position, item.raw
    require(head == (upper.head if upper else empty_head(cp.context, key)), 'output chain')
    if packet.returned:
        require((previous_position, previous_raw) == (upper.position, upper.raw), 'last output')
    return latest, packet.returned
