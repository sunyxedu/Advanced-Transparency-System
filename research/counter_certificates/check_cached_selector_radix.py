#!/usr/bin/env python3
"""Exact growing-tree/cache/rollback checks; no timing or complete-log claim."""

import argparse
from collections import Counter
from dataclasses import replace
import json
from pathlib import Path
import random

import cached_selector_radix as radix
import selector_transition as local


def value(number):
    return local.digest(b'cached-radix-check-value', str(number).encode())


def node_image(node):
    # Compare logical state and actual retained lists, excluding attempted work.
    return (node.current, node.root, tuple(node.headers), tuple(
        (tuple(page.entries), tuple(None if head is None else head.hashed
                                   for head in page.heads), page.nodes)
        for page in node.pages))


def audit_image(auditor):
    return auditor.state, tuple(sorted((nid, node_image(node))
                                     for nid, node in auditor.cache.items()))


def reject(auditor, slot, payload, proof, counts, name, **kwargs):
    before = audit_image(auditor)
    assert auditor.advance(slot, payload, proof, **kwargs) is None, name
    assert audit_image(auditor) == before, name
    counts[name] += 1


def prepared_checks(counts):
    for b in (2, 4, 8, 16):
        profile = local.Profile(value(900+b), b)
        retained, current = local.Writer(profile, 17), local.Writer(profile, 17)
        for step in range(5*b+3):
            slot, payload = step % b, value(step)
            before, token = node_image(current), current.undo_token()
            plan = current.prepare(slot, payload)
            assert node_image(current) == before
            current.commit(plan, retain=False)
            tentative = node_image(current)
            current.restore(token)
            assert node_image(current) == before
            current.commit(plan, retain=False)
            assert node_image(current) == tentative
            retained.set(slot, payload)
            assert retained.root == current.root
            assert all(retained.value(i) == current.value(i) for i in range(b))
            assert len(current.pages) == len(current.headers) == 1
            after = node_image(current)
            try:
                current.commit(plan, retain=False)
            except AssertionError:
                pass
            else:
                raise AssertionError('stale prepared update accepted')
            assert node_image(current) == after
            counts['prepare_undo_retry_stale_checks'] += 1


def exercise(b, counts):
    config = radix.Config(value(123), b)
    cuts = (0, 1, 2, config.max_height+1)
    writers = [radix.Writer(config) for _ in cuts]
    auditors = [radix.Auditor(config, cut) for cut in cuts]
    oracle, histories, packets = [], [[]], [[] for _ in cuts]
    rng = random.Random(16112026+b)
    assignments = []
    # Grow through two root changes, interleaving repeated overwrites.
    for slot in range(b*b+3):
        assignments.append(slot)
        if slot and slot % 3 == 0:
            assignments.extend((0, rng.randrange(slot+1)))
    assignments.extend(0 if step % 3 else rng.randrange(b*b+3)
                       for step in range(6*b+15))
    for step, slot in enumerate(assignments):
        payload = value(step+10000*b)
        old = oracle[slot] if slot < len(oracle) else local.ZERO
        for i, (cut, writer, auditor) in enumerate(zip(cuts, writers, auditors)):
            proof = writer.assign(slot, payload, cut)
            assert len(proof.lower) == min(cut, proof.after.height)
            if step < 18 or step % 13 == 0 or proof.after.height > proof.before.height:
                reject(auditor, slot, value(-1), proof, counts, 'wrong_new_value_rejections')
                reject(auditor, slot, payload, proof, counts, 'wrong_old_value_rejections',
                       expected_old=value(-2))
                reject(auditor, slot, payload, replace(proof, after=replace(
                    proof.after, root=value(-3))), counts, 'claimed_root_rejections')
                reject(auditor, True, payload, proof, counts, 'bool_slot_rejections')
                reject(auditor, proof.before.length+1, payload, proof, counts,
                       'skipped_slot_rejections')
                reject(auditor, slot, payload, replace(proof, after=replace(
                    proof.after, writes=proof.after.writes+1)), counts, 'counter_rejections')
                reject(auditor, slot, payload, replace(proof, lower=proof.lower+(None,)),
                       counts, 'extra_lower_step_rejections')
                for j, lower in enumerate(proof.lower):
                    if lower is None:
                        bad = object()
                    else:
                        bad = replace(lower, old=replace(lower.old, node=1 << 80))
                    malformed = proof.lower[:j]+(bad,)+proof.lower[j+1:]
                    reject(auditor, slot, payload, replace(proof, lower=malformed),
                           counts, 'malformed_lower_step_rejections')
                    if lower is not None:
                        omitted = proof.lower[:j]+(None,)+proof.lower[j+1:]
                        reject(auditor, slot, payload, replace(proof, lower=omitted),
                               counts, 'false_fresh_node_rejections')
                # Fault at every point of the actual cached-path commit, including
                # page rollover and root creation. Every retry starts unchanged.
                rollover = any(node.current.prefix == 2*b for node in auditor.cache.values())
                for fail in range(1, proof.after.height-min(cut, proof.after.height)+1):
                    reject(auditor, slot, payload, proof, counts, 'commit_fault_rollbacks',
                           expected_old=old, fail_after=fail)
                    if proof.after.height > proof.before.height:
                        counts['root_growth_fault_rollbacks'] += 1
                    if rollover:
                        counts['full_page_state_fault_rollbacks'] += 1
            assert auditor.advance(slot, payload, proof, expected_old=old) == old
            assert auditor.state == writer.state
            occupancy = auditor.check_cache()
            assert occupancy['field_capacity'] <= 2*len(oracle)+b*(writer.state.height+1)
            counts['cache_occupancy_checks'] += 1
            packets[i].append((slot, payload, proof, old))
            reject(auditor, slot, payload, proof, counts, 'stale_update_rejections')
        if slot == len(oracle):
            oracle.append(payload)
        else:
            oracle[slot] = payload
        histories.append(list(oracle))
        assert len({writer.state for writer in writers}) == 1
        counts['cache_independent_public_roots'] += 1
        for writer, auditor, cut in zip(writers, auditors, cuts):
            for read_slot in sorted({0, slot, len(oracle)-1, rng.randrange(len(oracle))}):
                proof = writer.read_current(read_slot, cut)
                assert auditor.read(read_slot, proof) == oracle[read_slot]
                counts['cached_current_reads'] += 1
                if proof.lower:
                    bad_opening = replace(proof.lower[0], entry=replace(
                        proof.lower[0].entry, value=value(-20)))
                    bad = replace(proof, lower=(bad_opening,)+proof.lower[1:])
                    assert auditor.read(read_slot, bad) is None
                    counts['bad_cached_reads'] += 1

    for writer in writers:
        assert len(writer.archive.objects) == writer.stats['path_changes']
        writer.detach()
    for cut, writer, ledger in zip(cuts, writers, packets):
        # Rebuild each auditor from transmitted updates after writer current
        # state is gone; its public roots must follow exactly the same chain.
        replay = radix.Auditor(config, cut)
        for slot, payload, packet, old in ledger:
            assert replay.advance(slot, payload, packet, expected_old=old) == old
            replay.check_cache()
            counts['detached_update_replays'] += 1
        for state, history in zip(writer.states[1:], histories[1:]):
            for slot in sorted({0, len(history)//2, len(history)-1}):
                proof = writer.archive.prove(state, slot)
                assert len(proof.lower) == state.height
                assert radix.verify_read(config, state, slot, proof) == history[slot]
                assert radix.verify_read(config, state, len(history), proof) is None
                assert radix.verify_read(config, state, slot, replace(
                    proof, lower=proof.lower[:-1])) is None
                first = proof.lower[0]
                bad = replace(first, header=replace(first.header, page=-1))
                assert radix.verify_read(config, state, slot, replace(
                    proof, lower=(bad,)+proof.lower[1:])) is None
                counts['detached_original_root_reads'] += 1
    return dict(degree=b, cuts=list(cuts), slots=len(oracle), assignments=len(assignments),
                height=writers[0].state.height,
                provider_versions=len(writers[0].archive.objects),
                auditor_cache=[a.check_cache() for a in auditors])


def boundary_checks(counts):
    config = radix.Config(value(111), 2, word_bits=3)
    writer, auditor = radix.Writer(config), radix.Auditor(config, 1)
    for step in range(config.limit):
        proof = writer.assign(step, value(step), 1)
        assert auditor.advance(step, value(step), proof) == local.ZERO
    before = writer.state
    try:
        writer.assign(0, value(99), 1)
    except AssertionError:
        pass
    else:
        raise AssertionError('writer accepted counter overflow')
    assert writer.state == before
    overflow = radix.Update(before, replace(before, writes=before.writes+1), ())
    reject(auditor, 0, value(99), overflow, counts, 'counter_exhaustion_rejections')
    foreign = radix.Config(value(112), 2, word_bits=3)
    other = radix.Auditor(foreign, 1)
    new_writer = radix.Writer(config)
    packet = new_writer.assign(0, value(1), 1)
    reject(other, 0, value(1), packet, counts, 'cross_context_rejections')
    full = writer.archive.prove(writer.state, 0)
    assert radix.verify_read(foreign, writer.state, 0, full) is None
    counts['foreign_historical_read_rejections'] += 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('Assertions are part of this diagnostic; run without -O.')
    counts = Counter()
    prepared_checks(counts)
    profiles = [exercise(b, counts) for b in (2, 4, 8, 16)]
    boundary_checks(counts)
    assert counts['root_growth_fault_rollbacks'] > 0
    assert counts['full_page_state_fault_rollbacks'] > 0
    result = dict(status='passed', counts=dict(counts), profiles=profiles,
                  direct_provider_archive_retains_all_versions=True,
                  auditor_retains_current_pages_only=True,
                  full_raw_audit_implemented=False, native_durability_implemented=False,
                  claims_complete_sota=False, claims_novelty=False, timing_run=False)
    output = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(output)
    print(output, end='')


if __name__ == '__main__':
    main()
