#!/usr/bin/env python3
"""Actual fusion split/merge rollback, page rollover and detached controls."""

import argparse
from collections import Counter
import json
from pathlib import Path
import random

from check_selective_node_journal import operations, route
import selective_node_journal as narrow
import wide_buffer_tree as tree
import wide_node_journal as undo


def fingerprint(node):
    p, q, d = node.pending, node.queues, node.directory
    controls = []
    for local in p.tree.nodes:
        controls.append(None if local is None else
            (local.identity, local.leaf, local.words(), tuple(local.control.keys),
             local.parent, local.parent_slot))
    pages = tuple((number, tuple(page.entries), tuple(page.log.chunks), tuple(page.log.heads), page.cached)
                  for number, page in sorted(p.pages.live.items()))
    longs = tuple((number, tuple(page.chunks), tuple(page.heads))
                  for number, page in sorted(d.pages.live.items()))
    return (node.highwater, node.ref, tuple(node.children),
            p.cursor, tuple(p.selectors), p.base, p.fresh.number, tuple(p.free), tuple(p.values),
            p.tree.root, p.tree.count, tuple(p.tree.free), tuple(controls),
            p.pages.total, pages, len(p.checkpoints), p.checkpoints[-1],
            tuple(tuple(getattr(q, name)) for name in ('next', 'prev', 'bucket', 'head', 'tail',
                                                      'count', 'enext', 'eprev')),
            q.first, q.last, tuple(d.values), d.present, d.selectors, d.cursor,
            d.base, d.fresh, d.pages.total, longs, len(d.checkpoints), d.checkpoints[-1])


def check_current(node, counts):
    p, pending = node.pending.p, node.pending
    pending.audit()
    node.queues.audit(pending.handles.values(), lambda physical: route(node, pending.values[physical].key))
    header = node.directory.checkpoints[-1][1]
    for digit, ref in enumerate(node.directory.values):
        assert bool(header.present & (1 << digit)) == (ref is not None)
        if ref is not None:
            code, ordinal = header.selected(p, digit)
            field = node.directory.pages[header.pages[code].page].chunks[ordinal]
            assert field.slot == digit and field.child == ref
            counts['current_child_bindings'] += 1
    counts['independent_fusion_states'] += 1


def fixture(word_bits, arity, b, t, counts):
    p = tree.Profile(word_bits, arity, b, t)
    level = 1
    while b**level < 8*p.p:
        level += 1
    node = tree.Node(p, 0, level, 0, b**level, None)
    reference = tree.Node(p, 0, level, 0, b**level, None)
    journal = undo.Journal(node)
    narrow.compact(reference)
    initial_wrap = journal.work['initial_wrapped_cells']
    rng, row, accepted, max_records, max_replace = random.Random(731+b+t), 0, 0, 0, 0

    def run(edits, replacement=False):
        nonlocal accepted, max_records, max_replace
        child = (accepted % b, tree.radix.Ref(accepted % b+1, accepted+1,
                    p.hash(b'journal-child', p.words(accepted))))
        before = fingerprint(node)
        for phase in ('first_field', 'before_capture', 'after_compaction', None):
            old_hashes = node.pending.ledger.calls+node.directory.ledger.calls
            old_events = node.pending.tree.events.copy()
            journal.begin()
            assert not journal.undo and len(journal.saved)+len(journal.tails) <= 40
            try:
                operations(node, edits, child, phase)
            except RuntimeError:
                assert phase is not None
            else:
                assert phase is None
            records = len(journal.undo)
            growth = sum(node.pending.tree.events[k]-old_events[k] for k in
                         ('initialized_key_slots', 'rebuilt_entries'))
            allowance = 256*(len(edits)*(p.micro.depth_limit+1)+growth+p.selector_words+1)
            assert records <= allowance
            assert journal.work['initial_wrapped_cells'] == initial_wrap
            max_records = max(max_records, records)
            if replacement:
                # Replacing a value searches but never rewrites the fusion
                # key controls. Undo does not scale with full key capacity.
                assert growth == 0 and records <= 80+8*p.selector_words
                max_replace = max(max_replace, records)
                counts['bounded_overwrite_journals'] += 1
            if phase is None:
                journal.commit()
                operations(reference, edits, child)
                assert fingerprint(node) == fingerprint(reference)
                check_current(node, counts)
                accepted += 1
            else:
                journal.rollback()
                assert fingerprint(node) == before
                assert node.pending.ledger.calls+node.directory.ledger.calls >= old_hashes
                counts['exact_semantic_rollbacks'] += 1
        assert not journal.active and not journal.undo and not journal.saved and not journal.tails
        assert len(node.pending.pages.live) == len(node.directory.pages.live) == 2

    for cycle in range(2):
        keys = [4*i+1+cycle for i in range(2*b*t+1)]
        for key in keys:
            run(((key, row),)); row += 1
        for _ in range(24):
            run(((rng.choice(keys), row),), replacement=True); row += 1
        rng.shuffle(keys)
        for key in keys:
            run(((key, None),))
        assert node.pending.tree.count == 0
    assert node.pending.tree.events['splits'] > 0 and node.pending.tree.events['merges'] > 0
    assert node.pending.tree.events['root_contractions'] > 0
    assert node.pending.events['page_cycles'] > 0 and node.directory.cycles > 0
    counts['committed_constructor_agreements'] += accepted
    return dict(word_bits=word_bits, arity=arity, degree=b, packing=t, capacity=p.p,
                accepted=accepted, maximum_undo_records=max_records,
                maximum_overwrite_records=max_replace, journal=dict(journal.work),
                attempted_fusion_work=dict(node.pending.tree.events),
                committed_fusion_work=dict(reference.pending.tree.events))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    counts = Counter()
    profiles = [fixture(*p, counts) for p in
                ((256, 4, 2, 1), (256, 4, 4, 1), (256, 4, 8, 2), (4096, 8, 8, 1))]
    result = dict(passed=True, counts=dict(counts), profiles=profiles,
                  whole_key_or_pool_copies_per_attempt=False, full_fingerprints_are_test_oracles=True,
                  timing_run=False, claims_complete_sota=False, claims_novelty=False)
    Path(args.output).write_text(json.dumps(result, indent=2, sort_keys=True)+'\n')
    print(json.dumps(dict(passed=True, counts=dict(counts))))


if __name__ == '__main__':
    main()
