"""Complete raw semantics checked in chronological and routed slot order.

The verifier has no mutable current-key dictionary and does not call the old
batch verifier. Deterministic routing is a circuit component; the remaining
hash/CPU compiler, proof backend and security parameters are not implemented.
"""

from dataclasses import dataclass, replace

from .batch_openings import extend_root, net_read, tree_read
from .buffered_transition import verify_update
from .counted_history import Row, chain, empty_head, leaf_hash, require
from .deterministic_routing import configure, route, switch_count
from .semantic_batches import Checkpoint, Update, projected, verify_batch


@dataclass(frozen=True)
class Packet:
    slots: tuple = ()
    old_net: tuple = ()
    old_rows: tuple = ()
    raw_frontier: tuple = ()
    row_frontier: tuple = ()
    rows: tuple = ()
    updates: tuple = ()
    controls: tuple = ()


@dataclass(frozen=True)
class Entry:
    row: Row
    initial: bool = False
    fresh: bool = False
    inserted: int | None = None
    inherited_successor: int | None = None


def typed(row):
    require(type(row) is Row and all(type(x) is int for x in
            (row.position, row.tag, row.key, row.slot, row.raw, row.count))
            and (row.successor is None or type(row.successor) is int)
            and type(row.kind) is str
            and all(type(x) is str for x in (row.previous, row.head, row.value)),
            'row encoding')


def initial_rows(old, packet):
    positions, work = net_read(old.net, packet.slots, packet.old_net)
    require(all(type(p) is int for p in positions), 'missing initial slot')
    indices = tuple(sorted(set(positions)))
    values, hashes = tree_read(old.context, 'row', old.row_root, old.net.cut,
                               indices, packet.old_rows)
    by_position = dict(zip(indices, values))
    entries = []
    for slot, position in zip(packet.slots, positions):
        row = by_position[position]
        typed(row)
        require(row.position == position and row.slot == slot, 'initial row binding')
        entries.append(Entry(row, initial=True))
    return entries, dict(initial_slots=len(entries), initial_net_hashes=work['hashes'],
                        initial_row_hashes=hashes)


def annotate(old, records, rows):
    """Source order fixes fresh allocation and adjacent repair expectations."""
    require(type(rows) is tuple, 'row framing')
    entries, cursor, allocated = [], 0, old.net.slots

    def take(kind):
        nonlocal cursor
        require(cursor < len(rows), 'missing semantic row')
        row = rows[cursor]
        typed(row)
        require(row.position == old.net.cut + cursor and row.kind == kind, 'row grammar')
        cursor += 1
        return row

    for offset, (raw, group) in enumerate(zip(records, projected(records))):
        ordinal = old.raw_count + offset
        value = leaf_hash(old.context, 'raw', raw.hex())
        for key in group:
            row = take('event')
            require(row.key == key and row.tag == int(key >= 0)
                    and row.raw == ordinal and row.value == value
                    and 0 <= row.slot <= allocated, 'source Event')
            require(row.head == chain(old.context, key, row.count, row.previous,
                                      row.position, ordinal, value), 'Event head')
            fresh = row.slot == allocated
            entries.append(Entry(row, fresh=fresh))
            if fresh:
                allocated += 1
                repair = take('repair')
                require(0 <= repair.slot < row.slot and repair.successor == key,
                        'adjacent insertion repair')
                entries.append(Entry(repair, inserted=key, inherited_successor=row.successor))
    require(cursor == len(rows), 'extra semantic row')
    return entries, allocated


def order(entry):
    return (1, 0, 0) if entry is None else (0, entry.row.slot, entry.row.position)


def inputs(old, records, packet):
    initial, work = initial_rows(old, packet)
    generated, allocated = annotate(old, records, packet.rows)
    items = initial + generated
    size = 1 << (max(1, len(items)) - 1).bit_length()
    return tuple(items + [None] * (size - len(items))), allocated, work


def reconfigure(old, records, packet):
    """Honest routing of even adversarial row data; no state-link checks here."""
    items, _, _ = inputs(old, records, packet)
    destinations = [0] * len(items)
    for destination, source in enumerate(sorted(range(len(items)), key=lambda i: order(items[i]))):
        destinations[source] = destination
    return replace(packet, controls=configure(destinations))


def convert(transition):
    rows, _ = verify_batch(transition.old, transition.new, transition.records, transition.packet)
    p = transition.packet
    if not transition.records:
        return Packet()
    packet = Packet(tuple(sorted(set(p.hints))), p.old_net, p.old_rows, p.raw_frontier,
                    p.row_frontier, rows, p.updates)
    return reconfigure(transition.old, transition.records, packet)


def verify(old, new, records, packet):
    require(type(old) is Checkpoint and type(new) is Checkpoint and type(packet) is Packet,
            'sorted relation shape')
    require(type(records) is tuple and all(type(raw) is bytes for raw in records), 'raw framing')
    require(old.context == new.context and old.net.handle is None and new.net.handle is None,
            'public checkpoints')
    if not records:
        require(old == new and packet == Packet(), 'empty sorted transition')
        return (), dict(initial_slots=0, states=0, switches=0, updates=0, forwards=0)
    items, allocated, work = inputs(old, records, packet)
    ordered = route(items, packet.controls)
    previous, last_order, padding = None, None, False
    for entry in ordered:
        if entry is None:
            padding = True
            continue
        require(not padding and (last_order is None or last_order < order(entry)),
                'routed state order')
        last_order = order(entry)
        row = entry.row
        if previous is None or previous.slot != row.slot:
            if entry.initial:
                require(row.slot < old.net.slots and row.position < old.net.cut,
                        'initial group')
            else:
                require(entry.fresh and row.kind == 'event' and row.slot >= old.net.slots,
                        'uninitialized slot')
                require(row.count == 1 and row.previous == empty_head(old.context, row.key),
                        'fresh Event state')
        else:
            require(not entry.initial and not entry.fresh and row.key == previous.key,
                    'same-slot identity')
            if row.kind == 'event':
                require(row.count == previous.count + 1 and row.previous == previous.head
                        and row.successor == previous.successor, 'current Event state')
            else:
                require(row.kind == 'repair' and entry.inserted is not None, 'repair entry')
                copied = ('tag', 'key', 'slot', 'raw', 'count', 'previous', 'head', 'value')
                require(all(getattr(row, field) == getattr(previous, field) for field in copied),
                        'repair preserved fields')
                require(previous.key < entry.inserted
                        and previous.successor == entry.inherited_successor
                        and (previous.successor is None or entry.inserted < previous.successor)
                        and row.successor == entry.inserted, 'current insertion gap')
        previous = row
    require(type(packet.updates) is tuple and len(packet.updates) == len(packet.rows),
            'update framing')
    net, forwards = old.net, 0
    for row, update in zip(packet.rows, packet.updates):
        require(type(update) is Update and update.new.handle is None, 'update shape')
        checked = verify_update(net, row.slot, update.new, update.proof)
        forwards += checked.forwards
        net = update.new
    raw_count, raw_root, a = extend_root(old.context, 'raw', old.raw_count, old.raw_root,
                                        packet.raw_frontier, (raw.hex() for raw in records))
    row_count, row_root, b = extend_root(old.context, 'row', old.net.cut, old.row_root,
                                        packet.row_frontier, packet.rows)
    require(new == Checkpoint(old.context, raw_count, raw_root, row_root, net)
            and row_count == net.cut and allocated == net.slots, 'sorted new checkpoint')
    work.update(states=len(packet.slots) + len(packet.rows), switches=switch_count(len(items)),
                updates=len(packet.rows), forwards=forwards, append_hashes=a + b)
    return packet.rows, work
