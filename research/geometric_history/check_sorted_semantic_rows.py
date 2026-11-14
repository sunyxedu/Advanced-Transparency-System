"""Independent slot-ordered semantics, including genuine-root attacks."""

from dataclasses import replace
from itertools import product
import json

from . import sorted_semantic_rows as relation
from .batch_openings import extend_root, net_open, peak_frontier, tree_open
from .buffered_transition import verify_update
from .compose_batches import Transition
from .counted_history import Row, chain, empty_head, key_for, leaf_hash
from .semantic_batches import Checkpoint, Producer, Update, public


def reject(call, reason=None):
    try:
        call()
    except ValueError as error:
        if reason is not None:
            assert str(error) == reason, (str(error), reason)
        return
    raise AssertionError('invalid semantic trace accepted')


def checked(old, new, records, packet):
    def forbidden(*args):
        raise AssertionError('new verifier called the old dictionary verifier')
    saved = relation.verify_batch
    relation.verify_batch = forbidden
    try:
        return relation.verify(old, new, records, packet)
    finally:
        relation.verify_batch = saved


def fixture(before, records, budget):
    producer = Producer(width=16, budget=budget)
    producer.batch(tuple(before))
    old, new, packet = producer.batch(tuple(records))
    flat = relation.convert(Transition(old, new, tuple(records), packet))
    expected = tuple(producer.source.rows[old.net.cut:])
    del producer, packet
    return old, new, tuple(records), flat, expected


def weak_roots(old, new, records, packet):
    net = old.net
    assert len(packet.rows) == len(packet.updates)
    for row, update in zip(packet.rows, packet.updates):
        verify_update(net, row.slot, update.new, update.proof)
        net = update.new
    nr, raw_root, _ = extend_root(old.context, 'raw', old.raw_count, old.raw_root,
                                   packet.raw_frontier, (r.hex() for r in records))
    nw, row_root, _ = extend_root(old.context, 'row', old.net.cut, old.row_root,
                                   packet.row_frontier, packet.rows)
    assert nw == net.cut and new == Checkpoint(old.context, nr, raw_root, row_root, net)


def reroot(old, new, packet):
    _, root, _ = extend_root(old.context, 'row', old.net.cut, old.row_root,
                              packet.row_frontier, packet.rows)
    net = packet.updates[-1].new if packet.updates else old.net
    return replace(new, row_root=root, net=net)


def malicious_row(old, new, records, packet, index, row, reason):
    rows = packet.rows[:index] + (row,) + packet.rows[index + 1:]
    changed = replace(packet, rows=rows)
    changed = relation.reconfigure(old, records, changed)
    forged = reroot(old, new, changed)
    weak_roots(old, forged, records, changed)
    reject(lambda: checked(old, forged, records, changed), reason)


def exercise(before, records, budget, counts):
    old, new, records, packet, expected = fixture(before, records, budget)
    rows, work = checked(old, new, records, packet)
    assert rows == expected
    counts['batches'] += 1
    counts['rows'] += len(rows)
    counts['switches'] += work['switches']
    if not records:
        return
    initial, _ = relation.initial_rows(old, packet)
    counts['initial_repair_rows'] += sum(x.row.kind == 'repair' for x in initial)
    for i, row in enumerate(rows):
        if row.kind == 'event' and row.count >= 2:
            stale = empty_head(old.context, row.key)
            forged = replace(row, previous=stale,
                             head=chain(old.context, row.key, row.count, stale,
                                        row.position, row.raw, row.value))
            malicious_row(old, new, records, packet, i, forged, 'current Event state')
            counts['stale_state_rejections'] += 1
            break
    for i, row in enumerate(rows):
        if row.kind == 'repair':
            malicious_row(old, new, records, packet, i, replace(row, count=row.count + 1),
                          'repair preserved fields')
            counts['repair_rejections'] += 1
            fresh = rows[i - 1]
            malicious_row(old, new, records, packet, i - 1,
                          replace(fresh, successor=fresh.key), 'current insertion gap')
            counts['gap_rejections'] += 1
            break
    missing = replace(packet, slots=(), old_net=(), old_rows=())
    missing = relation.reconfigure(old, records, missing)
    weak_roots(old, new, records, missing)
    reject(lambda: checked(old, new, records, missing), 'uninitialized slot')
    counts['missing_initial_rejections'] += 1
    if packet.controls:
        reject(lambda: checked(old, new, records, replace(packet, controls=(2,) + packet.controls[1:])),
               'non-Boolean switch')
        reject(lambda: checked(old, new, records, replace(packet, controls=packet.controls + (0,))),
               'extra switch')
        counts['routing_rejections'] += 2


def duplicate_old_key():
    producer = Producer(width=16, budget=64)
    producer.batch((b'a|old',))
    old = producer.checkpoint
    prior = producer.source.current[-1]
    slots = (prior.slot,)
    old_net = net_open(producer.net.arena, producer.net.checkpoint, slots)
    old_rows = tree_open(producer.row_tree, (prior.position,))
    raw_frontier, row_frontier = peak_frontier(producer.raw_tree), peak_frontier(producer.row_tree)
    raw = b'a|duplicate'
    value = leaf_hash(old.context, 'raw', raw.hex())
    pos, ordinal = old.net.cut, old.raw_count
    marker = replace(prior, position=pos, kind='event', raw=ordinal, count=prior.count + 1,
                     previous=prior.head, value=value,
                     head=chain(old.context, -1, prior.count + 1, prior.head, pos, ordinal, value))
    key = key_for(b'a')
    start = empty_head(old.context, key)
    duplicate = Row(pos + 1, 'event', 1, key, old.net.slots, prior.successor,
                    ordinal, 1, start,
                    chain(old.context, key, 1, start, pos + 1, ordinal, value), value)
    repair = replace(marker, position=pos + 2, kind='repair', successor=key)
    rows = (marker, duplicate, repair)
    updates = []
    for row in rows:
        _, net, proof = producer.net.step(row.slot)
        updates.append(Update(public(net), proof))
    nr, raw_root, _ = extend_root(old.context, 'raw', old.raw_count, old.raw_root,
                                   raw_frontier, (raw.hex(),))
    _, row_root, _ = extend_root(old.context, 'row', old.net.cut, old.row_root, row_frontier, rows)
    new = Checkpoint(old.context, nr, raw_root, row_root, public(producer.net.checkpoint))
    packet = relation.Packet(slots, old_net, old_rows, raw_frontier, row_frontier, rows, tuple(updates))
    packet = relation.reconfigure(old, (raw,), packet)
    del producer
    weak_roots(old, new, (raw,), packet)
    reject(lambda: checked(old, new, (raw,), packet), 'current insertion gap')
    return len(updates)


def main():
    counts = dict(batches=0, rows=0, switches=0, initial_repair_rows=0,
                  stale_state_rejections=0, repair_rejections=0, gap_rejections=0,
                  missing_initial_rejections=0, routing_rejections=0)
    alphabet = (b'', b'a|a', b'b|b', b'a,b,a|both')
    for before in ((), (b'a|old',), (b'a,b,c|old', b'd|other')):
        for records in product(alphabet, repeat=3):
            for budget in (64, 256):
                exercise(before, records, budget, counts)
        exercise(before, (), 64, counts)
    before = tuple(str(i).encode() + b'|old' for i in range(35))
    wide = b','.join(str(i).encode() for i in range(75)) + b'|all'
    for budget in (64, 128, 512):
        exercise(before, (wide, b'|zero', wide, b'a|fresh', b'a|repeat'), budget, counts)
    counts['duplicate_key_valid_local_updates'] = duplicate_old_key()
    counts['omission_rejections'] = 0
    for raw in (b'a,b|all', b'|zero'):
        old, new, records, packet, _ = fixture((b'a,b|old',), (raw,), 64)
        changed = replace(packet, rows=packet.rows[:-1], updates=packet.updates[:-1])
        forged = reroot(old, new, changed)
        weak_roots(old, forged, records, changed)
        reject(lambda: checked(old, forged, records, changed), 'missing semantic row')
        counts['omission_rejections'] += 1
    assert counts['initial_repair_rows'] and counts['stale_state_rejections'] and counts['gap_rejections']
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
