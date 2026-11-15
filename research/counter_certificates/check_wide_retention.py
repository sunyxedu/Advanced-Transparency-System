#!/usr/bin/env python3
"""Reclamation and exact retained proofs for wide pending headers."""

import argparse
from collections import Counter
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import random

import check_selective_retention as base
import wide_buffer_tree as tree
from wide_retention import Archive, Store, StreamingIndex


def fixture(t, count, distinct, threshold, seed):
    rng, checks = random.Random(seed), Counter()
    store = Store()
    writer = StreamingIndex(256, 4, 2, t, store)
    reference = tree.Index(256, 4, 2, t)
    policy = base.Retention(writer, threshold)
    source = []

    def publish(accepted):
        before = dict(policy.anchors)
        assert writer.publish() == reference.publish()
        assert writer.checkpoints[-1] == reference.checkpoints[-1]
        policy.install(writer.checkpoints[-1], accepted)
        if not accepted:
            assert before == policy.anchors
            checks['failed_publications_preserve_anchors'] += 1
        else:
            checks['accepted_publications'] += 1

    for i in range(count):
        slot = i if i < distinct else rng.randrange(distinct)
        source.append(slot)
        before = store.work['allocated_objects']
        writer.assign(slot)
        reference.assign(slot)
        assert writer.root.ref == reference.root.ref
        checks['assignment_root_equalities'] += 1
        if writer.rows == threshold:
            store.audit_creation_order()
            checks['frozen_creation_order_checks'] += 1
        result = policy.boundary(store.work['allocated_objects']-before)
        if i+1 in (1, 3, 9, 13, 257, count) or (i > 300 and i % 53 == 0):
            publish(True)
            if i+1 in (13, count):
                publish(True)
        if i % 41 == 0:
            publish(False)
        if result is not None:
            checks['coordinate_reference_checks'] += store.audit_coordinate_objects()
            archive = Archive(store, writer.spans)
            for original in policy.accepted:
                root, cp = policy.choose(original)
                key = rng.randrange(cp.distinct) if cp.distinct else 0
                expected = {k: r for r, k in enumerate(source[:cp.assignments])}.get(key)
                assert tree.verify(writer.p, writer.spans, root, key, archive.prove(cp, key)) == (True, expected)
                checks['immediate_post_collection_queries'] += 1
    if policy.frozen:
        assert len(store.young) <= 2*policy.envelope()
        policy.boundary(force=True)
    assert writer.online_hashes() == reference.online_hashes()
    assert store.work['maximum_body_bytes'] <= 16*writer.p.digest_bytes
    for node in writer.nodes:
        assert len(node.pending.pages.live) == len(node.directory.pages.live) == 2
        assert isinstance(node.pending.checkpoints, base.Recent)
    live = {**store.frozen, **store.young}
    for obj in live.values():
        if obj.tag == b'entry' and obj.body.startswith(base.LONG):
            field = base.entry(writer.p, obj.body)
            if field.child is not None and field.child.root not in live:
                checks['stale_payload_with_reclaimed_child'] += 1
    checks['frozen_partial_tails'] = sum(
        obj.tag == b'entry' and not obj.body.startswith(base.LONG)
        and len(base.entry(writer.p, obj.body).fields) < t for obj in store.frozen.values())
    pairs = [(old, policy.choose(old)) for old in policy.accepted]
    archive, full = Archive(store.detached(), writer.spans), reference.detach()
    metrics, collections = dict(store.work), list(policy.collections)
    live_count, total_allocated = len(live), store.next_uid
    checks['coordinate_reference_checks'] += archive.store.audit_coordinate_objects()
    del writer, reference, store, policy, live
    for original, selected in pairs:
        root, cp = selected
        image = {k: r for r, k in enumerate(source[:cp.assignments])}
        old_image = {k: r for r, k in enumerate(source[:original[1].assignments])}
        keys = sorted(set([0, cp.distinct, cp.distinct+1]+[
            rng.randrange(cp.distinct) for _ in range(6) if cp.distinct]))
        for key in keys:
            proof = archive.prove(cp, key)
            assert proof == full.prove(cp.publication, key)
            assert tree.verify(archive.p, archive.spans, root, key, proof) == (True, image.get(key))
            checks['exact_old_proof_equalities'] += 1
            checks['early_queries' if original[1].assignments < threshold else 'anchor_queries'] += 1
            if image.get(key) != old_image.get(key):
                checks['anchor_answer_differs_from_original'] += 1
            if proof.steps:
                final = proof.steps[-1]
                bad = replace(final, pending=replace(final.pending, answer=final.pending.answer+1))
                assert not tree.verify(archive.p, archive.spans, root, key,
                                       replace(proof, steps=proof.steps[:-1]+(bad,)))[0]
                checks['changed_row_rejections'] += 1
    for original, _ in pairs:
        cp = original[1]
        if cp.root.root not in archive.store.young and cp.root.root not in archive.store.frozen:
            try:
                archive.prove(cp, 0)
            except KeyError:
                checks['discarded_physical_roots_unavailable'] += 1
            else:
                raise AssertionError('discarded root readable')
    if count >= threshold and t > 1:
        assert checks['frozen_partial_tails']
    return {'packing': t, 'assignments': count, 'threshold': threshold,
            'retained_objects': live_count, 'total_allocated': total_allocated,
            'collections': collections, 'work': metrics, 'checks': dict(checks)}


def stale_payload_fixture():
    store = Store()
    writer = StreamingIndex(256, 4, 8, 1, store)
    image = {}
    for row, slot in enumerate(list(range(32))*5):
        writer.assign(slot)
        image[slot] = row
    writer.publish()
    root, cp = writer.checkpoints[-1]
    result = store.collect([cp.root.root], forced=True)
    live = {**store.frozen, **store.young}
    stale = 0
    for obj in live.values():
        if obj.tag == b'entry' and obj.body.startswith(base.LONG):
            field = base.entry(writer.p, obj.body)
            stale += int(field.child is not None and field.child.root not in live)
    assert stale > 0 and result['reclaimed'] > 0
    archive = Archive(store.detached(), writer.spans)
    del writer, store, live
    for key in range(34):
        assert tree.verify(archive.p, archive.spans, root, key, archive.prove(cp, key)) == (True, image.get(key))
    return {'fanout': 8, 'packing': 1, 'word_bits': 256,
            'stale_payload_with_reclaimed_child': stale, 'current_queries': 34,
            'collection': result, 'digest_bytes': archive.p.digest_bytes,
            'header_bytes': archive.p.header_bytes}


def run():
    profiles = [fixture(1, 768, 24, 8, 101), fixture(2, 1024, 32, 16, 102),
                fixture(16, 192, 96, 32, 103), fixture(16, 72, 48, 128, 104)]
    checks = Counter()
    for case in profiles:
        checks.update(case['checks'])
    assert sum(c['work'].get('automatic_collections', 0) for c in profiles) > 0
    stale = stale_payload_fixture()
    checks['stale_payload_with_reclaimed_child'] += stale['stale_payload_with_reclaimed_child']
    assert checks['discarded_physical_roots_unavailable'] > 0
    assert checks['anchor_answer_differs_from_original'] > 0
    files = [Path(__file__), Path(__file__).with_name('wide_retention.py'),
             Path(__file__).with_name('wide_buffer_tree.py')]
    return {'scope': 'wide-header retention and exact proofs; no timing',
            'source_sha256': {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files},
            'profiles': profiles, 'stale_payload_fixture': stale, 'checks': dict(checks),
            'limits': ['selected-anchor slot answers still need raw prefix/count bridges',
                       'certificate/signer/security-parameter premises remain external']}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    result = run()
    if args.output:
        args.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
