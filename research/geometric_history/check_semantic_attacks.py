"""Genuine-root negative cases for omitted raw semantics and wrong old gaps."""

from copy import deepcopy
from dataclasses import replace
import json

from .batch_openings import (extend_root, net_open, net_read, peak_frontier,
                             tree_open, tree_read)
from .buffered_transition import verify_update
from .semantic_batches import Checkpoint, Producer, Update, public, verify_batch


def reason(call, expected):
    try:
        call()
    except ValueError as error:
        assert str(error) == expected, (str(error), expected)
        return str(error)
    raise AssertionError('accepted invalid semantic batch')


def wrong_gap():
    source = Producer()
    source.batch((b'a|old',))
    snapshot = deepcopy(source)
    old, new, packet = source.batch((b'a|new',))
    # Marker has its correct old slot; a claims the genuine genesis gap.
    hints = (packet.hints[0], 0)
    slots = tuple(sorted(set(hints)))
    latest_by_slot = {row.slot: row for row in snapshot.source.current.values()}
    indices = tuple(sorted(latest_by_slot[s].position for s in slots))
    altered = replace(packet, hints=hints,
                      old_net=net_open(snapshot.net.arena, snapshot.net.checkpoint, slots),
                      old_rows=tree_open(snapshot.row_tree, indices))
    positions, _ = net_read(old.net, slots, altered.old_net)
    assert tuple(sorted(positions)) == indices
    tree_read(old.context, 'row', old.row_root, old.net.cut, indices, altered.old_rows)
    return reason(lambda: verify_batch(old, new, (b'a|new',), altered), 'old key/gap')


def omitted_events(raw, omit):
    source = Producer()
    source.batch((b'a,b|old',))
    honest = deepcopy(source)
    old, _, honest_packet = honest.batch((raw,))
    generated = honest.source.rows[old.net.cut:]
    selected = generated[:-omit]
    updates = []
    for row in selected:
        before, after, proof = source.net.step(row.slot)
        verify_update(public(before), row.slot, public(after), proof)
        updates.append(Update(public(after), proof))
    raw_count, raw_root, _ = extend_root(old.context, 'raw', old.raw_count,
                                         old.raw_root, peak_frontier(source.raw_tree), (raw.hex(),))
    row_count, row_root, _ = extend_root(old.context, 'row', old.net.cut,
                                         old.row_root, peak_frontier(source.row_tree), selected)
    forged = Checkpoint(old.context, raw_count, raw_root, row_root, public(source.net.checkpoint))
    assert row_count == forged.net.cut
    packet = replace(honest_packet, updates=tuple(updates))
    rejection = reason(lambda: verify_batch(old, forged, (raw,), packet), 'missing update')
    return dict(legitimate_local_updates=len(updates), missing_generated_rows=omit,
                raw_root=raw_root, row_root=row_root, net_root=forged.net.root,
                rejection=rejection)


def main():
    results = dict(wrong_genuine_gap=wrong_gap(),
                   omitted_incidence=omitted_events(b'a,b|both', 1),
                   omitted_zero_label_marker=omitted_events(b'|zero-label', 1))
    print(json.dumps(results, sort_keys=True))


if __name__ == '__main__':
    main()
