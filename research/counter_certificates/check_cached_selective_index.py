#!/usr/bin/env python3
"""Independent images, exact audits, rollback and detached old-pin queries."""

import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import random

import cached_selective_index as index
import check_cached_selective_block_budget as literal
from check_selective_node_journal import fingerprint as upper_fingerprint
import merkle_ordinal_block as block


CONTEXT = sha256(b'cached-selective-index-diagnostic').digest()


def semantic(role):
    nodes = []
    for node in role.nodes:
        if type(node) is index.Leaf:
            assert node.store is None
            nodes.append((node.owner, node.lo, node.span, node.highwater, node.pin, node.ref))
        else:
            nodes.append((node.owner, node.level, node.lo, node.span, upper_fingerprint(node)))
    return (role.pin, role.root.owner, role.rows, role.slots, role.next_header,
            tuple(sorted(role.events.items())), tuple(nodes))


def image(writer):
    def leaf_values(node, tree, lo, height):
        if tree is None:
            return {}
        if height == 0:
            return {} if tree.value is None else {lo: tree.value}
        return leaf_values(node, tree.left, lo, height-1) | leaf_values(node, tree.right, lo+(1 << (height-1)), height-1)

    def visit(node):
        if type(node) is index.Leaf:
            return leaf_values(node, node.store.tree, node.lo, node.pin.height)
        result = {}
        for owner in node.children:
            if owner is not None:
                result.update(visit(writer.nodes[owner]))
        for key, physical in node.pending.handles.items():
            row = node.pending.values[physical].row
            assert result.get(key, -1) < row
            result[key] = row
        return result
    return visit(writer.root)


def bad_update(role, slot, packet, counts, name, fault=None):
    before, old_work = semantic(role), role.work.copy()
    assert not role.advance(slot, packet, fault)
    assert role.pending is None and semantic(role) == before
    assert role.work['hash_calls'] >= old_work['hash_calls']
    counts[name] += 1


def public_size(proof):
    bodies = 1
    for step in proof.steps:
        bodies += 2
        for opening in step.pending.openings:
            bodies += 1
            if opening.position:
                bodies += len(opening.position.lists)+len(opening.position.trees)
        if step.directory is not None:
            bodies += 2
            if step.directory.position:
                bodies += len(step.directory.position.lists)+len(step.directory.position.trees)
    if proof.leaf is not None:
        bodies += 2+len(proof.leaf.witness.frontier)
    return bodies


def geometry(role):
    upper = [n for n in role.nodes if type(n) is not index.Leaf]
    assert all(n.lo == 0 or n.span > 2*role.p.t for n in upper)
    assert len({n.level for n in upper if n.lo == 0}) == sum(n.lo == 0 for n in upper)
    bound = role.pin.height+sum((role.slots-1)//role.p.spans[j]
        for j in range(1, role.pin.height+1) if role.p.spans[j] > 2*role.p.t)
    assert len(upper) <= bound
    return bound


def fixture(b, t, cut, counts):
    p = index.Profile(CONTEXT, b, t, cut)
    writer, role, independent = index.Writer(p), index.Auditor(p), index.Auditor(p)
    model, rng = literal.Model(b, t, 1 << cut), random.Random(89+b+13*t+cut)
    assert writer.pin == role.pin == independent.pin
    pins, source_slots = [writer.pin], []
    distinct = max(48, 3*(1 << cut)+3, 4*b*t+3)
    sequence = list(range(distinct))
    sequence += list(reversed(range(distinct)))*2
    shuffled = list(range(distinct))
    rng.shuffle(shuffled)
    sequence += shuffled+[i % 3 for i in range(96)]+list(range(distinct, distinct+17))
    maximum_cascade, maximum_undo = 0, 0
    last_bottom = None
    for step, slot in enumerate(sequence):
        previous, old_nodes = writer.pin, len(writer.nodes)
        previous_forwards = writer.events['forwards']
        packet = writer.append(slot)
        created = len(writer.nodes) > old_nodes
        maximum_cascade = max(maximum_cascade, writer.events['forwards']-previous_forwards)
        assert packet.before == previous
        before = semantic(role)
        wrong = replace(packet, after=replace(packet.after,
            root=replace(packet.after.root, root=bytes(p.digest_bytes))))
        bad_update(role, slot, wrong, counts, 'false_after_pin_rollbacks')
        if step % 7 == 0:
            bad_update(role, slot, packet, counts, 'precommit_fault_rollbacks', 'before_commit')
            if packet.after.height:
                bad_update(role, slot, packet, counts, 'upper_mutation_fault_rollbacks', 'after_upper')
            if packet.bottom is not None:
                bad_update(role, slot, packet, counts, 'bottom_fault_rollbacks', 'after_bottom')
            if created:
                bad_update(role, slot, packet, counts, 'new_node_fault_rollbacks', 'after_create')
        if packet.bottom is not None:
            frame, update = packet.bottom, packet.bottom.update
            witness = update.witness
            variants = [None, replace(frame, owner=frame.owner+1), replace(frame, lo=frame.lo+1),
                        replace(frame, span=frame.span*2),
                        replace(frame, update=replace(update, before=replace(update.before, root=bytes(p.digest_bytes)))),
                        replace(frame, update=replace(update, witness=replace(witness,
                            values=(False,)+witness.values[1:]))),
                        replace(frame, update=replace(update, witness=replace(witness,
                            frontier=witness.frontier+(bytes(p.digest_bytes),))))]
            for bottom in variants:
                bad_update(role, slot, replace(packet, bottom=bottom), counts, 'bad_bottom_rollbacks')
            last_bottom = frame
        elif step % 5 == 0:
            extra = last_bottom or index.Bottom(0, 0, 1, None)
            bad_update(role, slot, replace(packet, bottom=extra), counts, 'unused_bottom_rollbacks')
        if role.slots and step % 11 == 0:
            other = 0 if slot else 1
            bad_update(role, other, packet, counts, 'own_slot_binding_rollbacks')
        if step % 13 == 0:
            plan = role.prepare(slot, packet)
            assert plan is not None and role.pin == packet.before
            try:
                role.snapshot()
            except AssertionError:
                counts['partial_publication_rejections'] += 1
            else:
                raise AssertionError('prepared state published')
            assert role.prepare(slot, packet) is None and role.pending is plan
            role.abort(plan)
            assert semantic(role) == before
            try:
                role.commit(plan)
            except AssertionError:
                counts['stale_plan_rejections'] += 1
            else:
                raise AssertionError('aborted plan committed')
            counts['prepared_abort_restores_all_state'] += 1
        assert role.advance(slot, packet)
        assert independent.advance(slot, packet)
        assert writer.snapshot() == role.snapshot() == independent.snapshot()
        geometry(role)
        counts['nonoverflowing_interval_geometry_checks'] += 1
        model.assign(slot)
        source_slots.append(slot)
        assert image(writer) == model.expected
        for name in ('bottom_writes', 'bottom_batches', 'cold_root_writes', 'forwards',
                     'upper_mutations', 'upper_receives', 'upper_root_receives', 'upper_growths', 'cold_growths'):
            assert writer.events[name] == role.events[name] == independent.events[name] == model.events[name]
        assert role.objects is role.block_versions is None
        for current, produced in zip(role.nodes, writer.nodes):
            assert current.ref == produced.ref
            if type(current) is index.Leaf:
                assert current.store is None and current.pin == produced.pin
            else:
                assert not current.journal.active
                assert len(current.pending.pages.live) == len(current.directory.pages.live) == 2
                assert current.pending.checkpoints.last == produced.pending.checkpoints.last
                assert current.directory.checkpoints.last == produced.directory.checkpoints.last
        counts['literal_original_cut_images'] += 1
        counts['independent_auditor_pin_agreements'] += 2
        pins.append(packet.after)
        if step % 17 == 0:
            bad_update(role, slot, packet, counts, 'stale_update_rejections')
        maximum_undo = max(maximum_undo, role.work['maximum_live_journal_records'])
    assert writer.events['forwards'] > 0
    if p.block_size <= 2*t:
        assert writer.events['bottom_batches'] == 0
        counts['nonoverflowing_bottom_interval_profiles'] += 1
    else:
        assert writer.events['bottom_batches'] > 0
    upper_nodes = sum(type(n) is not index.Leaf for n in role.nodes)
    h, d = role.pin.height, role.pin.slots
    assert upper_nodes <= sum((d+p.spans[j]-1)//p.spans[j] for j in range(1, h+1))
    retained_role_fields = upper_nodes*p.p
    assert writer.events['bottom_writes'] <= writer.rows
    archive = writer.detach()
    assert writer.nodes is writer.root is writer.objects is writer.block_versions is None
    stores = {id(item[0]):item[0] for item in archive.block_versions if item is not None}
    for store in stores.values():
        assert store.detached and store.tree is None
        store.pin = None  # Old reads must use their selected archived version.
    literal_state, cursor, maximum_bodies = {}, 0, 0
    foreign = index.Profile(sha256(b'other-index-source').digest(), b, t, cut)
    for pin in pins:
        while cursor < pin.rows:
            literal_state[source_slots[cursor]] = cursor
            cursor += 1
        requests = {0, pin.slots, pin.slots+1}
        if pin.slots:
            requests.update((pin.slots-1, rng.randrange(pin.slots), rng.randrange(pin.slots)))
        if pin.slots <= 8:
            requests.update(range(pin.slots))
        for slot in sorted(requests):
            work, verified = Counter(), Counter()
            prior = archive.objects.work.copy()
            proof = archive.prove(pin, slot, work)
            assert index.verify(p, pin, slot, proof, verified) == (True, literal_state.get(slot))
            bodies = public_size(proof)
            allowance = 1+max(1, pin.slots).bit_length()
            assert bodies <= 100*allowance
            assert work['topology_nodes'] == verified['topology_nodes'] <= 2*allowance+1
            assert archive.objects.work['object_reads']-prior['object_reads'] <= 100*allowance
            assert archive.objects.work['short_probe_calls']-prior['short_probe_calls'] <= 16*t*allowance
            maximum_bodies = max(maximum_bodies, bodies)
            counts['detached_original_cut_queries'] += 1
            counts['old_cut_logarithmic_query_ledgers'] += 1
            assert not index.verify(foreign, pin, slot, proof)[0]
            assert not index.verify(p, pin, slot, replace(proof, steps=list(proof.steps)))[0]
            counts['bad_profile_or_proof_shape_rejections'] += 2
            if proof.leaf is not None:
                leaf = proof.leaf
                changed = replace(leaf, witness=replace(leaf.witness, values=(False,)))
                assert not index.verify(p, pin, slot, replace(proof, leaf=changed))[0]
                assert not index.verify(p, pin, slot, replace(proof, leaf=None))[0]
                counts['bad_bottom_query_rejections'] += 2
            elif proof.steps:
                assert not index.verify(p, pin, slot, replace(proof, steps=proof.steps[:-1]))[0]
                assert not index.verify(p, pin, slot, replace(proof, leaf=object()))[0]
                counts['nonexact_query_consumption_rejections'] += 2
    return dict(b=b, t=t, block_size=1 << cut, rows=role.rows, slots=role.slots,
                original_cuts=len(pins), word_bytes=p.word_bytes, digest_bytes=p.digest_bytes,
                setup_hashes=p.setup_hashes, upper_nodes=upper_nodes, bottom_blocks=len(stores),
                retained_role_physical_fields=retained_role_fields,
                role_bottom_payloads=0, maximum_cascade=maximum_cascade,
                refined_upper_node_bound=geometry(role),
                maximum_undo_records=maximum_undo, maximum_query_bodies=maximum_bodies,
                events=dict(writer.events), auditor_work=dict(role.work),
                archived_upper_objects=archive.objects.next_uid,
                header_address_handles=len(archive.block_versions))


def finite(counts):
    p = index.Profile(CONTEXT, 2, 1, 1, address_bits=8)
    writer, role = index.Writer(p), index.Auditor(p)
    accepted = 0
    while not writer.poisoned:
        before = semantic(role)
        try:
            packet = writer.append(0 if accepted > 3 else accepted)
        except AssertionError:
            assert semantic(role) == before
            break
        assert role.advance(0 if accepted > 3 else accepted, packet)
        accepted += 1
    assert accepted and role.next_header < p.counter_limit
    assert role.snapshot() == writer.pin
    counts['finite_capacity_fail_closed'] += 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    counts = Counter()
    profiles = [fixture(b, t, cut, counts) for b, t, cut in
                ((2, 1, 1), (4, 1, 2), (4, 2, 2), (8, 2, 3), (4, 2, 4), (8, 4, 6),
                 (2, 4, 1), (4, 4, 2))]
    assert max(p['maximum_cascade'] for p in profiles) >= 2
    finite(counts)
    result = dict(status='passed', counts=dict(sorted(counts.items())), profiles=profiles,
                  timing_run=False, claims_complete_sota=False, claims_novelty=False,
                  full_source_composition_implemented=False,
                  caller_must_certify_original_source=True,
                  predecessor_and_archive_maps_are_oracles=True,
                  literal_scans_are_test_oracles=True, durable_recovery_implemented=False)
    encoded = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(encoded)
    print(encoded, end='')


if __name__ == '__main__':
    main()
