#!/usr/bin/env python3
"""Check real hash-DAG reclamation, unchanged proofs and current-only pointers."""

import argparse
from collections import Counter
from dataclasses import replace
import gc
from hashlib import sha256
import json
from pathlib import Path
import random
import weakref

import cached_selective_index as base
import check_selective_retention as objects
import retained_cached_index as kept
import wide_cached_index as direct


def reachable(store, pin):
    """Independent full enumeration, used only by the diagnostic."""
    todo, found, intervals = [pin.root.root], set(), set()
    while todo:
        hashed = todo.pop()
        if hashed == store.p.nil or hashed in found:
            continue
        obj = store.get(hashed)
        found.add(hashed)
        if obj.tag in (base.UPPER, base.LEAF):
            h = (objects.node_header(store.p, obj.body) if obj.tag == base.UPPER else
                 base.leaf_header(store.p, obj.body))
            key = (h.level if obj.tag == base.UPPER else 0, h.lo)
            assert key not in intervals
            intervals.add(key)
        todo.extend(store.children(obj))
    return found


def audit(writer, counts, exact=False):
    r, arena = writer.retention, writer.objects
    pins = [writer.pin]+list(r.anchors.values())
    live = set()
    for pin in pins:
        found = reachable(arena, pin)
        assert len(found) <= r.image_budget(pin)
        live.update(found)
        counts['bounded_image_graphs'] += 1
    assert len(live) <= r.image_budget(writer.pin)+r.anchor_budget
    if exact:
        assert live == set(arena.young)
        counts['exact_collected_unions'] += 1
    assert not arena.frozen and not arena.frozen_entries
    assert arena.audit_coordinate_objects() == len(arena.young_entries)
    arena.audit_creation_order()
    assert writer.block_versions == []
    for node in writer.nodes:
        if type(node) is base.Leaf:
            assert node.store.versions == [(node.store.pin, node.store.tree)]
            assert node.store.pin == node.pin
            counts['current_only_bottom_stores'] += 1
    assert sum(pin.rows for pin in r.anchors.values()) < 4*max(1, writer.rows)


def exercise(degree, packing, cut, counts):
    p = kept.Profile(sha256(b'retained-wide-index').digest(), degree, packing, cut)
    writer, reference, auditor = kept.Writer(p), direct.Writer(p), kept.Auditor(p)
    archive = kept.Archive(p, writer.objects, ())
    other = direct.Archive(p, reference.objects, reference.block_versions)
    rng = random.Random(55+degree+packing+cut)
    image, accepted, all_pins = [], {}, []
    max_body = 0
    for step in range(420):
        slot = len(image) if step < 64 and step % 2 == 0 else rng.randrange(max(1, len(image)))
        prior = [weakref.ref(n.store.tree) for n in writer.nodes
                 if type(n) is base.Leaf and n.store.tree is not None]
        packet = writer.append(slot)
        assert packet == reference.append(slot)
        assert auditor.advance(slot, packet)
        counts['unchanged_updates_and_own_audits'] += 1
        if slot == len(image):
            image.append(step)
        else:
            image[slot] = step
        if step < 12 or step % 11 == 0:
            pin = writer.snapshot()
            writer.retention.install(pin)
            accepted[pin.rows] = (pin, tuple(image))
            all_pins.append(pin)
            assert writer.retention.selected(pin) == pin
        for key in {0, slot, len(image)-1, len(image)}:
            proof = archive.prove(writer.pin, key)
            assert proof == other.prove(reference.pin, key)
            expected = image[key] if key < len(image) else None
            assert kept.verify(p, writer.pin, key, proof) == (True, expected)
            counts['unchanged_current_queries'] += 1
            if proof.leaf is not None:
                w = proof.leaf.witness
                bad = replace(proof, leaf=replace(proof.leaf, witness=replace(w, values=(step+17,))))
                assert not kept.verify(p, writer.pin, key, bad)[0]
                counts['changed_bottom_preimage_rejections'] += 1
        counts['released_previous_bottom_roots'] += sum(x() is None for x in prior)
        if step % 37 == 0:
            writer.retention.boundary(force=True)
            audit(writer, counts, exact=True)
        max_body = max(max_body, writer.objects.work['maximum_body_bytes'])
    writer.retention.boundary(force=True)
    audit(writer, counts, exact=True)
    retired = [pin for pin in all_pins if pin.root.root not in writer.objects.young]
    assert retired
    for pin in retired:
        try:
            archive.prove(pin, 0)
        except KeyError:
            counts['retired_physical_root_unavailable'] += 1
        else:
            raise AssertionError('retired physical root unexpectedly served')
    anchors = list(writer.retention.anchors.values())
    current_trees = [weakref.ref(n.store.tree) for n in writer.nodes
                     if type(n) is base.Leaf and n.store.tree is not None]
    arena, retention = writer.objects, writer.retention
    archive = writer.detach()
    # This local loop variable can otherwise keep the last tree alive.
    gc.collect()
    assert all(ref() is None for ref in current_trees)
    assert not archive.block_versions and retention.writer is None
    assert set(arena.young) == set().union(*(reachable(arena, pin) for pin in anchors))
    for pin in anchors:
        saved, expected = accepted[pin.rows]
        assert saved == pin
        for slot in range(len(expected)+2):
            proof = archive.prove(pin, slot)
            assert proof == other.prove(pin, slot)
            assert kept.verify(p, pin, slot, proof) == (True, expected[slot] if slot < len(expected) else None)
            counts['detached_anchor_queries'] += 1
    assert arena.work['allocated_objects'] > len(arena.young)
    return dict(degree=degree, packing=packing, cut=cut, rows=writer.rows,
                anchors=len(anchors), original_pins=len(all_pins), retired_pins=len(retired),
                objects=len(arena.young), created_objects=arena.work['allocated_objects'],
                anchor_row_mass=sum(pin.rows for pin in anchors), maximum_body_bytes=max_body,
                retention_work=dict(retention.work), arena_work=dict(arena.work))


def automatic(counts):
    p = kept.Profile(sha256(b'retained-automatic').digest(), 2, 1, 1)
    writer, auditor = kept.Writer(p), kept.Auditor(p)
    first = writer.append(0)
    assert auditor.advance(0, first)
    writer.retention.install(writer.pin)
    original = writer.pin
    for _ in range(5000):
        packet = writer.append(0)
        assert auditor.advance(0, packet)
    assert writer.objects.work['automatic_collections'] > 0
    assert writer.objects.work['forced_collections'] == 0
    archive = kept.Archive(p, writer.objects, ())
    assert kept.verify(p, original, 0, archive.prove(original, 0)) == (True, 0)
    assert kept.verify(p, writer.pin, 0, archive.prove(writer.pin, 0)) == (True, 5000)
    audit(writer, counts)
    counts['automatic_collection_updates'] += 5001
    work = dict(writer.objects.work)
    assert work['automatic_trace_steps'] <= 8*work['allocated_objects']
    assert work['automatic_reclaimed_objects'] > 0
    return work


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    counts = Counter()
    profiles = [exercise(*p, counts) for p in ((2, 1, 1), (4, 1, 2), (4, 2, 4), (8, 1, 3))]
    auto = automatic(counts)
    assert counts['released_previous_bottom_roots'] > 0
    result = dict(passed=True, counts=dict(counts), profiles=profiles, automatic=auto,
        unchanged_public_index_relation=True, current_only_private_bottom_versions=True,
        geometric_reclamation=True, all_original_physical_roots_retained=False,
        full_source_relation=False, timing_run=False, claims_complete_sota=False, claims_novelty=False)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True)+'\n')
    print(json.dumps(dict(passed=True, counts=dict(counts))))


if __name__ == '__main__':
    main()
