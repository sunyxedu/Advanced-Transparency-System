"""State-free witness composition, rewinding, framing and parenthesization."""

from copy import deepcopy
from dataclasses import replace
from itertools import product
import json

from .batch_openings import net_read
from .compose_batches import Transition, compose, net_open_catalogue
from .semantic_batches import Producer, verify_batch


def reject(call):
    try:
        call()
    except ValueError:
        return
    raise AssertionError('invalid composition accepted')


def verify(transition):
    return verify_batch(transition.old, transition.new, transition.records, transition.packet)


def fixture(before, blocks, budget):
    producer = Producer(width=14, budget=budget)
    producer.batch(tuple(before))
    out = []
    for records in blocks:
        old, new, packet = producer.batch(tuple(records))
        out.append(Transition(old, new, tuple(records), packet))
    expected = tuple(producer.source.rows[out[0].old.net.cut:out[-1].new.net.cut])
    del producer
    return tuple(out), expected


def two(before, first, second, budget, counts):
    (left, right), expected = fixture(before, (first, second), budget)
    combined, stats = compose(left, right)
    actual, work = verify(combined)
    assert actual == expected and combined.old == left.old and combined.new == right.new
    assert work['updates'] == stats['child_updates']
    counts['compositions'] += 1
    counts['rows'] += len(actual)
    if not stats['empty_side']:
        counts['remapped_new_predecessors'] += stats['remapped_new_predecessors']
        counts['update_only_rewind_bodies'] += stats['update_only_rewind_bodies']
        counts['catalogue_net_bodies'] += stats['net_catalogue_bodies']
        counts['catalogue_row_nodes'] += stats['row_catalogue_nodes']
        # Deleting an actually required original body must fail reconstruction.
        catalogue = {item.body.root(): item for item in combined.packet.old_net
                     if item.body is not None}
        if catalogue:
            del catalogue[combined.old.net.root]
            reject(lambda: net_open_catalogue(combined.old.net,
                                              tuple(sorted(set(combined.packet.hints))), catalogue))
            counts['missing_body_rejects'] += 1
        # A right child's genuine proof is usually bound to a later root.
        slots = tuple(sorted(set(right.packet.hints)))
        if slots and max(slots) < left.old.net.slots and left.old.net.root != right.old.net.root:
            reject(lambda: net_read(left.old.net, slots, right.packet.old_net))
            counts['genuine_later_path_rejects'] += 1
    reject(lambda: compose(left, replace(right, old=replace(right.old, raw_count=right.old.raw_count + 1))))
    counts['adjacency_rejects'] += 1
    if left.records:
        changed = replace(left, records=(left.records[0] + b'\x00',) + left.records[1:])
        reject(lambda: compose(changed, right))
        counts['changed_raw_rejects'] += 1
        changed = replace(left, packet=replace(left.packet, updates=left.packet.updates[:-1]))
        reject(lambda: compose(changed, right))
        counts['changed_child_rejects'] += 1
    return combined


def main():
    counts = dict(compositions=0, rows=0, remapped_new_predecessors=0,
                  update_only_rewind_bodies=0, catalogue_net_bodies=0,
                  catalogue_row_nodes=0, missing_body_rejects=0,
                  genuine_later_path_rejects=0, adjacency_rejects=0,
                  changed_raw_rejects=0, changed_child_rejects=0,
                  three_way_parenthesizations=0, tree_merges=0)
    alphabet = (b'', b'a|A', b'b|B', b'a,b,a|AB')
    for before in ((), (b'a|old',), (b'a,b,c|old', b'd|old')):
        for records in product(alphabet, repeat=3):
            for cut in (0, 1, 2, 3):
                for budget in (56, 224):
                    two(before, records[:cut], records[cut:], budget, counts)
    # Wide old states and long fresh/repeated streams force path forwarding,
    # old-row peak reshaping and untouched slots with changed ancestor bodies.
    before = tuple(str(i).encode() + b'|old' for i in range(48))
    later = tuple(str((i * 17) % 75).encode() + b',a|' + bytes([i]) for i in range(80))
    for cut in (1, 7, 16, 39, 63, 79):
        for budget in (56, 112, 448):
            two(before, later[:cut], later[cut:], budget, counts)
    for middle in alphabet:
        children, expected = fixture(before[:7], ((b'a,c|first',), (middle,), (b'b,d,a|last',)), 56)
        a, b, c = children
        ab, _ = compose(a, b); left, _ = compose(ab, c)
        bc, _ = compose(b, c); right, _ = compose(a, bc)
        assert verify(left)[0] == verify(right)[0] == expected
        assert (left.old, left.new, left.records) == (right.old, right.new, right.records)
        counts['three_way_parenthesizations'] += 1
    children, expected = fixture(before, tuple((raw,) for raw in later[:32]), 112)
    level = list(children)
    while len(level) > 1:
        next_level = []
        for i in range(0, len(level), 2):
            combined, _ = compose(level[i], level[i + 1])
            verify(combined)
            next_level.append(combined)
            counts['tree_merges'] += 1
        level = next_level
    assert verify(level[0])[0] == expected
    assert counts['remapped_new_predecessors'] > 0
    assert counts['update_only_rewind_bodies'] > 0
    assert counts['genuine_later_path_rejects'] > 0
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
