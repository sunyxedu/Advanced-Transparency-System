#!/usr/bin/env python3
"""Reject/commit actual selector, queue and page changes without node copies."""

import argparse
from collections import Counter
import json
from pathlib import Path
import random

import check_selective_buffer_tree as tree
import check_selective_packed_buffer as packed
import selective_node_journal as undo


def route(node, key):
    assert node.lo <= key < node.lo+node.span
    return (key-node.lo)//(node.span//node.pending.p.b)


def fingerprint(node):
    """Full semantic scan solely for the independent rollback test oracle."""
    p, q, d = node.pending, node.queues, node.directory
    pages = tuple((number, tuple(page.entries), tuple(page.log.chunks), tuple(page.log.heads), page.cached)
                  for number, page in sorted(p.pages.live.items()))
    longs = tuple((number, tuple(page.chunks), tuple(page.heads))
                  for number, page in sorted(d.pages.live.items()))
    return (node.highwater, node.ref, tuple(node.children),
            p.cursor, p.selectors, p.base, p.fresh.number,
            tuple(p.keys), tuple(sorted(p.handles.items())), tuple(p.values),
            p.order.index, p.order.inverse, p.order.active, p.order.count, tuple(p.order.free),
            p.pages.total, pages, len(p.checkpoints), p.checkpoints[-1],
            tuple(tuple(getattr(q, name)) for name in ('next', 'prev', 'bucket', 'head', 'tail',
                                                      'count', 'enext', 'eprev')),
            q.first, q.last, tuple(d.values), d.present, d.selectors, d.cursor,
            d.base, d.fresh, d.pages.total, longs, len(d.checkpoints), d.checkpoints[-1])


def check_current(node, counts):
    p, pending = node.pending.p, node.pending
    pending.order.audit()
    assert pending.keys == sorted(pending.handles)
    node.queues.audit(pending.handles.values(), lambda physical: route(node, pending.values[physical].key))
    header = pending.checkpoints[-1][1]
    for physical, field in enumerate(pending.values):
        code, ordinal = header.selected(p, physical)
        desc = header.pages[code]
        assert pending.pages[desc.page].entries[ordinal] == field
        counts['current_field_bindings'] += 1
    header = node.directory.checkpoints[-1][1]
    for digit, ref in enumerate(node.directory.values):
        assert bool(header.present & (1 << digit)) == (ref is not None)
        if ref is not None:
            code, ordinal = header.selected(p, digit)
            field = node.directory.pages[header.pages[code].page].chunks[ordinal]
            assert field.slot == digit and field.child == ref
            counts['current_child_bindings'] += 1


def operations(node, edits, child, phase=None):
    pending, q = node.pending, node.queues
    for i, (key, row) in enumerate(edits):
        if row is None:
            q.remove(pending.handles[key])
            pending.edit(key, None)
        else:
            pending.edit(key, row)
            q.touch(pending.handles[key], route(node, key))
            node.highwater = max(node.highwater, row+1)
        if phase == 'first_field' and i == 0:
            raise RuntimeError('injected after field/queue mutation')
    if phase == 'before_capture':
        raise RuntimeError('injected after possible page rollover')
    pending.capture()
    if child is not None:
        digit, ref = child
        node.directory.set(digit, ref)
        node.children[digit] = ref.owner
    node.ref = (pending.checkpoints[-1][0], node.directory.checkpoints[-1][0], node.highwater)
    undo.compact(node)
    if phase == 'after_compaction':
        raise RuntimeError('injected after replacing live page references')


def fixture(b, t, steps, counts):
    p = packed.Profile(b, t)
    level = 1
    while b**level < 3*b*t:
        level += 1
    span = b**level
    node, reference = tree.Node(p, 0, level, 0, span, None), tree.Node(p, 0, level, 0, span, None)
    journal = undo.Journal(node)
    undo.compact(reference)
    rng, row = random.Random(171+b+31*t), 0
    max_records, crosses = 0, 0
    for step in range(steps):
        keys = set(node.pending.keys)
        edits = []
        for _ in range(1+rng.randrange(2*t)):
            if keys and (len(keys) >= 2*b*t or rng.randrange(4) == 0):
                key = rng.choice(sorted(keys))
                keys.remove(key)
                edits.append((key, None))
            else:
                digit, offset = rng.randrange(b), rng.randrange(min(3*t, span//b))
                key = digit*(span//b)+offset
                keys.add(key)
                edits.append((key, row))
                row += 1
        child = None if step % 3 == 0 else (step % b,
            tree.Ref(step % b+1, step+1, p.hash(b'diagnostic-child', p.words(step))))
        before = fingerprint(node)
        cycles = node.pending.events['page_cycles']
        for phase in ('first_field', 'before_capture', 'after_compaction'):
            old_hashes = node.pending.ledger.calls+node.directory.ledger.calls
            journal.begin()
            try:
                operations(node, edits, child, phase)
            except RuntimeError:
                pass
            else:
                raise AssertionError('fault injection did not fire')
            footprint = len(journal.undo)
            assert footprint <= 40*len(edits)+8
            max_records = max(max_records, footprint)
            journal.rollback()
            assert fingerprint(node) == before
            assert node.pending.ledger.calls+node.directory.ledger.calls >= old_hashes
            assert not journal.active and not journal.undo and not journal.saved and not journal.tails
            counts['exact_semantic_rollbacks'] += 1
            counts['failed_hash_work_retained'] += 1
        journal.begin()
        operations(node, edits, child)
        assert len(journal.undo) <= 40*len(edits)+8
        journal.commit()
        operations(reference, edits, child)
        assert fingerprint(node) == fingerprint(reference)
        assert len(node.pending.pages.live) == len(node.directory.pages.live) == 2
        assert journal.work['initial_wrapped_cells'] <= 12*p.p+12*p.b
        crosses += node.pending.events['page_cycles'] > cycles
        check_current(node, counts)
        counts['committed_constructor_agreements'] += 1
        counts['bounded_undo_record_checks'] += 4
    assert crosses > 0 and node.directory.cycles > 0
    return dict(b=b, t=t, physical_fields=p.p, accepted_steps=steps,
                maximum_undo_records=max_records, steps_crossing_a_page_cycle=crosses,
                current_pages=4, current_header_payloads=2, journal=dict(journal.work))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    counts = Counter()
    profiles = [fixture(b, t, 256, counts) for b, t in ((2, 1), (4, 1), (8, 1), (4, 2), (8, 2), (16, 2))]
    result = dict(status='passed', counts=dict(counts), profiles=profiles,
                  timing_run=False, claims_complete_sota=False, claims_novelty=False,
                  full_source_composition_implemented=False, durable_transactions_implemented=False,
                  predecessor_containers_are_correctness_oracles=True,
                  full_fingerprints_are_test_oracles=True)
    encoded = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(encoded)
    print(encoded, end='')


if __name__ == '__main__':
    main()
