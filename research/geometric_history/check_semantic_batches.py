"""Sparse semantic proofs versus full replay, including detached old queries."""

from copy import deepcopy
from dataclasses import replace
from itertools import product
import json

from .batch_openings import (extend_root, net_open, net_read, peak_frontier,
                             tree_open, tree_read)
from .buffered_transition import verify_update
from .counted_history import (Row, chain, empty_head, key_for, leaf_hash)
from .semantic_batches import (Batch, Checkpoint, Producer, Update, history,
                               public, verify_batch, verify_history)


def reject(call):
    try:
        call()
    except ValueError:
        return
    raise AssertionError('malformed semantic/history relation accepted')


def partitions(records):
    for mask in range(1 << (len(records) - 1)):
        blocks, start = [], 0
        for end in range(1, len(records)):
            if mask >> (end - 1) & 1:
                blocks.append(records[start:end]); start = end
        blocks.append(records[start:])
        yield blocks


def run_schedule(blocks, budget, totals):
    producer = Producer(budget=budget)
    detached = []
    for block in [()] + list(blocks) + [()]:
        block = tuple(block)
        old, new, packet = producer.batch(block)
        derived, work = verify_batch(old, new, block, packet)
        assert derived == tuple(producer.source.rows[old.net.cut:new.net.cut])
        assert work['updates'] == new.net.cut - old.net.cut
        assert work['update_positions'] == work['updates'] + work['forwards']
        assert work['old_slots'] <= work['distinct_keys']
        if block:
            assert work['read_positions'] <= sum(
                min(1 << level, work['old_slots'])
                for level in range(old.net.capacity.bit_length()))
        totals['batches'] += 1
        totals['derived_rows'] += len(derived)
        totals['old_slots'] += work['old_slots']
        totals['forwards'] += work['forwards']
        if block:
            bads = [replace(packet, hints=packet.hints[:-1]),
                    replace(packet, hints=packet.hints + (0,)),
                    replace(packet, updates=packet.updates[:-1]),
                    replace(packet, updates=packet.updates + packet.updates[:1]),
                    replace(packet, row_frontier=packet.row_frontier[:-1])]
            for bad in bads:
                reject(lambda: verify_batch(old, new, block, bad))
                totals['batch_rejects'] += 1
            for changed in (replace(new, raw_count=new.raw_count + 1),
                            replace(new, raw_root='0' * 64),
                            replace(new, row_root='0' * 64),
                            replace(new, context='wrong-context')):
                reject(lambda: verify_batch(old, changed, block, packet))
                totals['batch_rejects'] += 1
            changed = (block[0] + b'\x00',) + block[1:]
            reject(lambda: verify_batch(old, new, changed, packet))
            totals['batch_rejects'] += 1
        else:
            reject(lambda: verify_batch(old, replace(new, raw_count=new.raw_count + 1), (), packet))
            totals['batch_rejects'] += 1
        # Save ORIGINAL-root packets. Later verification has no producer.
        n = new.raw_count
        queries = [(key_for(b'a'), 0, n), (key_for(b'b'), n // 2, n),
                   (key_for(b'never-present'), 0, n), (key_for(b'a'), n, n)]
        for key, start, stop in queries:
            proof = history(producer, key, start, stop)
            expected = tuple((r.raw, producer.source.records[r.raw])
                             for r in producer.source.postings.get(key, [])
                             if start <= r.raw < stop)
            expected_current = producer.source.current.get(key)
            detached.append((new, key, start, stop, proof, expected, expected_current))
    del producer
    for cp, key, start, stop, proof, expected, expected_current in detached:
        current, returned = verify_history(cp, key, start, stop, proof)
        assert current == expected_current
        assert tuple((r.raw, r.payload) for r in returned) == expected
        totals['detached_histories'] += 1
        totals['repair_current_histories'] += int(current is not None and current.kind == 'repair')
        totals['empty_histories'] += int(not returned)
        reject(lambda: verify_history(replace(cp, row_root='0' * 64), key, start, stop, proof))
        totals['history_rejects'] += 1
        if returned:
            for changed in (replace(proof, returned=proof.returned[:-1]),
                            replace(proof, returned=(replace(proof.returned[0], payload=b'wrong'),)
                                    + proof.returned[1:])):
                reject(lambda: verify_history(cp, key, start, stop, changed))
                totals['history_rejects'] += 1


def genuine_row_attacks(totals):
    producer = Producer()
    producer.batch((b'a|0', b'a|1', b'a|2', b'a|3', b'a|4'))
    key, cp = key_for(b'a'), producer.checkpoint
    proof = history(producer, key, 0, 2)
    # All leaves remain genuine, but skip the adjacent occurrence at count 3.
    skipped = producer.source.postings[key][3].position
    altered = replace(proof, successor=skipped)
    position = producer.source.current[key].position
    indices = tuple(sorted({position} | {p for p in
                         (altered.lower, altered.upper, altered.successor) if p is not None}))
    altered = replace(altered, rows=tree_open(producer.row_tree, indices))
    tree_read(cp.context, 'row', cp.row_root, cp.net.cut, indices, altered.rows)
    reject(lambda: verify_history(cp, key, 0, 2, altered))
    totals['genuine_nonadjacent_rejects'] += 1
    # A genuine earlier Event cannot stand in for the current same-slot row.
    old_tree = producer.row_tree
    old, new, packet = producer.batch((b'a|next',))
    positions, _ = net_read(old.net, tuple(sorted(set(packet.hints))), packet.old_net)
    stale = producer.source.postings[key][0].position
    current_a = producer.source.postings[key][-2].position
    altered_indices = tuple(sorted({stale if p == current_a else p for p in positions}))
    altered = replace(packet, old_rows=tree_open(old_tree, altered_indices))
    tree_read(old.context, 'row', old.row_root, old.net.cut, altered_indices, altered.old_rows)
    reject(lambda: verify_batch(old, new, (b'a|next',), altered))
    totals['genuine_stale_row_rejects'] += 1

    # Obtain an actual current repair row for an application key.
    names = sorted((key_for(str(i).encode()), str(i).encode()) for i in range(16))
    first, second = names[4][1], names[9][1]
    producer = Producer()
    producer.batch((first + b'|x', second + b'|y'))
    cp, key = producer.checkpoint, key_for(first)
    current = producer.source.current[key]
    assert current.kind == 'repair'
    proof = history(producer, key, 0, cp.raw_count)
    altered = replace(proof, upper=current.position)
    indices = tuple(sorted({current.position} | {p for p in
                         (altered.lower, altered.upper, altered.successor) if p is not None}))
    altered = replace(altered, rows=tree_open(producer.row_tree, indices))
    tree_read(cp.context, 'row', cp.row_root, cp.net.cut, indices, altered.rows)
    reject(lambda: verify_history(cp, key, 0, cp.raw_count, altered))
    totals['genuine_repair_boundary_rejects'] += 1


def duplicate_slot_attack(totals):
    source = Producer()
    source.batch((b'a|first',))
    old, raw, key = source.checkpoint, b'a|second', key_for(b'a')
    honest = deepcopy(source)
    _, _, honest_packet = honest.batch((raw,))
    marker = honest.source.rows[old.net.cut]
    value = leaf_hash(old.context, 'raw', raw.hex())
    position = old.net.cut + 1
    previous = empty_head(old.context, key)
    fake = Row(position, 'event', 1, key, old.net.slots, None, old.raw_count,
               1, previous, chain(old.context, key, 1, previous, position, old.raw_count, value),
               value)
    updates = []
    for row in (marker, fake):
        before, after, proof = source.net.step(row.slot)
        verify_update(public(before), row.slot, public(after), proof)
        updates.append(Update(public(after), proof))
        totals['malicious_valid_local_updates'] += 1
    raw_count, raw_root, _ = extend_root(old.context, 'raw', old.raw_count,
                                         old.raw_root, peak_frontier(source.raw_tree), (raw.hex(),))
    row_count, row_root, _ = extend_root(old.context, 'row', old.net.cut,
                                         old.row_root, peak_frontier(source.row_tree), (marker, fake))
    forged = Checkpoint(old.context, raw_count, raw_root, row_root, public(source.net.checkpoint))
    assert row_count == forged.net.cut
    packet = replace(honest_packet, updates=tuple(updates))
    reject(lambda: verify_batch(old, forged, (raw,), packet))
    totals['duplicate_slot_rejects'] += 1
    return dict(raw_root=raw_root, row_root=row_root, net_root=forged.net.root,
                old_slot=honest.source.current[key].slot, forged_slot=fake.slot)


def main():
    totals = dict(batches=0, derived_rows=0, old_slots=0, forwards=0,
                  batch_rejects=0, detached_histories=0, repair_current_histories=0,
                  empty_histories=0, history_rejects=0, genuine_nonadjacent_rejects=0,
                  genuine_stale_row_rejects=0, genuine_repair_boundary_rejects=0,
                  malicious_valid_local_updates=0, duplicate_slot_rejects=0)
    alphabet = (b'', b'a|A', b'b|B', b'a,b,a|AB')
    schedules = 0
    for records in product(alphabet, repeat=3):
        for blocks in partitions(records):
            for budget in (48, 192):
                run_schedule(blocks, budget, totals)
                schedules += 1
    records = tuple([b'|zero\x00', b'\xff,\x00|\x80', b'a,b,a|again'] +
                    [str(i).encode() + b',a|' + bytes([i]) for i in range(55)] +
                    [b','.join(str(i).encode() for i in range(80)) + b'|fanout'] +
                    [b'a|repeat'] * 20)
    for length in (1, 7, len(records)):
        for budget in (48, 384):
            run_schedule([records[i:i+length] for i in range(0, len(records), length)],
                         budget, totals)
            schedules += 1
    genuine_row_attacks(totals)
    roots = duplicate_slot_attack(totals)
    assert totals['repair_current_histories'] > 0 and totals['forwards'] > 0
    print(json.dumps(dict(schedules=schedules, totals=totals, counterexample=roots), sort_keys=True))


if __name__ == '__main__':
    main()
