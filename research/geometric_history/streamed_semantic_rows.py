"""Complete sorted-row semantics with one-pass proof and source sections.

The semantic row table remains live. Archive/source ownership and a bounded
byte/CPU compiler remain separate from this exact object-level verifier.
"""

from dataclasses import dataclass

from .buffered_anchors import Checkpoint as NetCheckpoint
from .buffered_transition import verify_update
from .counted_history import chain, empty_head, leaf_hash, require
from .deterministic_routing import switch_count
from .semantic_batches import Checkpoint, Update, projected
from .sorted_semantic_rows import Entry, order, typed
from .streamed_openings import AppendFrontier, Cursor, net_read, tree_read
from .streamed_routing import route


@dataclass(frozen=True)
class Packet:
    slots: tuple = ()
    old_net: object = ()
    old_rows: object = ()
    raw_frontier: tuple = ()
    row_frontier: tuple = ()
    rows: object = ()
    updates: object = ()
    controls: object = ()


def check_states(context, ordered):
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
            if not entry.initial:
                require(entry.fresh and row.kind == 'event', 'uninitialized slot')
                require(row.count == 1 and row.previous == empty_head(context, row.key),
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


def verify(old, new, records, packet):
    require(type(old) is Checkpoint and type(new) is Checkpoint and type(packet) is Packet,
            'streamed relation shape')
    require(type(old.net) is NetCheckpoint and type(new.net) is NetCheckpoint
            and old.context == new.context and old.net.handle is None and new.net.handle is None,
            'public checkpoints')
    require(all(type(x) is int for x in (old.raw_count, new.raw_count, old.net.cut, new.net.cut))
            and 0 <= old.raw_count <= new.raw_count and 0 <= old.net.cut <= new.net.cut,
            'checkpoint counts')
    raw_stream = Cursor(records)
    if new.raw_count == old.raw_count:
        require(old == new and packet.slots == packet.raw_frontier == packet.row_frontier == (),
                'empty sorted transition')
        raw_stream.finish('nonempty identity records')
        for stream in (packet.old_net, packet.old_rows, packet.rows, packet.updates, packet.controls):
            Cursor(stream).finish('nonempty identity witness')
        return (), dict(initial_slots=0, states=0, switches=0, updates=0, forwards=0)

    positions, reads = net_read(old.net, packet.slots, packet.old_net)
    require(all(type(p) is int for p in positions), 'missing initial slot')
    indices = tuple(sorted(set(positions)))
    values, row_hashes = tree_read(old.context, 'row', old.row_root, old.net.cut,
                                  indices, packet.old_rows)
    by_position = dict(zip(indices, values))
    items = []
    for slot, position in zip(packet.slots, positions):
        row = by_position[position]
        typed(row)
        require(row.position == position and row.slot == slot and row.slot < old.net.slots
                and row.position < old.net.cut, 'initial row binding')
        items.append(Entry(row, initial=True))
    initial_count = len(items)
    row_stream, updates = Cursor(packet.rows), Cursor(packet.updates)
    raw_frontier = AppendFrontier(old.context, 'raw', old.raw_count, old.raw_root,
                                  packet.raw_frontier)
    row_frontier = AppendFrontier(old.context, 'row', old.net.cut, old.row_root,
                                  packet.row_frontier)
    net, allocated = old.net, old.net.slots
    work = dict(initial_slots=initial_count, initial_net_hashes=reads['hashes'],
                initial_row_hashes=row_hashes, net_query_visits=reads['query_visits'],
                updates=0, forwards=0, update_positions=0, source_value_hashes=0)

    def take(kind):
        row = row_stream.take('missing semantic row')
        typed(row)
        require(row.position == old.net.cut + row_stream.count - 1 and row.kind == kind,
                'row grammar')
        return row

    def emit(entry):
        nonlocal net
        update = updates.take('missing update')
        require(type(update) is Update and type(update.new) is NetCheckpoint
                and update.new.handle is None, 'update shape')
        checked = verify_update(net, entry.row.slot, update.new, update.proof)
        work['forwards'] += checked.forwards
        work['update_positions'] += checked.positions
        work['updates'] += 1
        net = update.new
        row_frontier.append(entry.row)
        items.append(entry)

    for ordinal in range(old.raw_count, new.raw_count):
        raw = raw_stream.take('missing raw record')
        require(type(raw) is bytes, 'raw framing')
        raw_frontier.append(raw.hex())
        value = leaf_hash(old.context, 'raw', raw.hex())
        work['source_value_hashes'] += 1
        for key in projected((raw,))[0]:
            row = take('event')
            require(row.key == key and row.tag == int(key >= 0) and row.raw == ordinal
                    and row.value == value and 0 <= row.slot <= allocated, 'source Event')
            require(row.head == chain(old.context, key, row.count, row.previous,
                                      row.position, ordinal, value), 'Event head')
            fresh = row.slot == allocated
            emit(Entry(row, fresh=fresh))
            if fresh:
                allocated += 1
                repair = take('repair')
                require(0 <= repair.slot < row.slot and repair.successor == key,
                        'adjacent insertion repair')
                emit(Entry(repair, inserted=key, inherited_successor=row.successor))
    raw_stream.finish('extra raw records')
    row_stream.finish('extra semantic row')
    updates.finish('extra updates')
    count = 1 << (max(1, len(items)) - 1).bit_length()
    ordered = route(items + [None] * (count - len(items)), packet.controls)
    check_states(old.context, ordered)
    raw_count, raw_root, a = raw_frontier.finish()
    row_count, row_root, b = row_frontier.finish()
    require(new == Checkpoint(old.context, raw_count, raw_root, row_root, net)
            and row_count == net.cut and allocated == net.slots, 'sorted new checkpoint')
    work.update(states=len(items), switches=switch_count(count), append_hashes=a + b,
                raw_records=raw_stream.count)
    return tuple(entry.row for entry in items[initial_count:]), work
