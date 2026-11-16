#!/usr/bin/env python3
"""Check exact digest-field updates and rollovers; no timing/security estimate."""

import argparse
from collections import Counter
from dataclasses import replace
import hashlib
import itertools
import json
from pathlib import Path
import random

import selector_transition as local
from check_skew_page_authentication import HashLedger, PositionProof, verify_position


def value(i):
    return hashlib.sha256(b'selector-transition-fixture/'+str(i).encode()).digest()


def reject(verifier, slot, new_value, proof, claim, counts, name):
    before = verifier.root, verifier.accepted
    assert verifier.advance(slot, new_value, proof, claim) is None, name
    assert (verifier.root, verifier.accepted) == before
    counts[name] += 1


def exercise(b, assignments, counts, negative):
    profile, node = local.Profile(value(711), b), 17
    initial_values = tuple(value(1000+s) for s in range(b))
    writer = local.Writer(profile, node, initial_values)
    _, initial = local.base(profile, node, 0, initial_values, HashLedger())
    assert initial.commitment() == writer.root
    verifier = local.Verifier(profile, node, writer.root)
    oracle, packets = list(initial_values), []
    initial_calls = writer.ledger.calls
    normal = rollover = disclosed_entries = 0
    for i, slot in enumerate(assignments):
        old_root, old_header = writer.root, writer.current
        old_page = writer.pages[-1]
        old_value = oracle[slot]
        new_value = old_value if i % 7 == 0 else value(2000+i)
        proof = writer.set(slot, new_value)
        expected_root = writer.root
        result = local.transition(profile, node, old_root, slot, new_value, proof)
        assert result is not None and result[0] == old_value and result[1] == writer.current
        assert verifier.root == old_root
        assert proof.old == old_header
        if proof.rollover_entries:
            rollover += 1
            disclosed_entries += len(proof.rollover_entries)
            assert len(proof.rollover_entries) == 2*b
            assert result[1].page == old_header.page+1 and result[1].prefix == b
            counts['exact_rollovers'] += 1
        else:
            normal += 1
            assert 1 <= len(proof.top) <= 2
            assert len(proof.position.lists)+len(proof.position.trees) <= 2*(2*b+1).bit_length()+2
            assert result[1].page == old_header.page and result[1].prefix == old_header.prefix+1
            counts['constant_cell_append_proofs'] += 1
        counts['honest_proof_body_bytes'] += proof.body_bytes()

        if negative:
            reject(verifier, slot, new_value, proof, value(-1), counts, 'false_new_root_rejections')
            reject(verifier, slot, value(-2), proof, expected_root, counts, 'wrong_requested_value_rejections')
            reject(verifier, True, new_value, proof, expected_root, counts, 'boolean_slot_rejections')
            reject(verifier, slot, b'short', proof, expected_root, counts, 'short_digest_rejections')
            for name, old in (
                    ('old_selector_rejections', replace(old_header, selectors=old_header.selectors ^ 1)),
                    ('old_prefix_rejections', replace(old_header, prefix=old_header.prefix+1)),
                    ('old_page_rejections', replace(old_header, page=old_header.page+1)),
                    ('cross_node_rejections', replace(old_header, node=18)),
                    ('cross_context_rejections', replace(old_header, context=value(712)))):
                reject(verifier, slot, new_value, replace(proof, old=old), expected_root, counts, name)
            incorrect_page = replace(writer.current, page=old_header.page+2)
            reject(verifier, slot, new_value, proof, incorrect_page.commitment(), counts,
                   'claimed_page_reuse_or_skip_rejections')
            if b > 1:
                other = (slot+1) % b
                wrong = replace(writer.current, selectors=profile.replace(
                    writer.current.selectors, other, writer.current.selected(slot)))
                assert wrong.commitment() != writer.root
                reject(verifier, slot, new_value, proof, wrong.commitment(), counts,
                       'untargeted_field_change_rejections')
            if proof.rollover_entries:
                entries = proof.rollover_entries
                variants = (
                    ('missing_rollover_entry_rejections', entries[:-1]),
                    ('extra_rollover_entry_rejections', entries+(entries[-1],)),
                    ('reordered_rollover_rejections', (entries[1], entries[0])+entries[2:]),
                    ('changed_rollover_value_rejections', (replace(entries[0], value=value(-5)),)+entries[1:]),
                    ('rollover_foreign_page_rejections', (replace(entries[0], page=old_header.page+1),)+entries[1:]),
                    ('rollover_invalid_slot_rejections', (replace(entries[0], slot=b),)+entries[1:]))
                for name, altered in variants:
                    reject(verifier, slot, new_value, replace(proof, rollover_entries=altered),
                           expected_root, counts, name)
                reject(verifier, slot, new_value, replace(proof, top=(b'\0'*72,)),
                       expected_root, counts, 'rollover_extra_field_rejections')
            else:
                for name, altered in (
                        ('missing_top_cell_rejections', replace(proof, top=proof.top[:-1])),
                        ('extra_top_cell_rejections', replace(proof, top=proof.top+(proof.top[0],)*2)),
                        ('changed_top_cell_rejections', replace(proof, top=(b'\0'*72,)+proof.top[1:])),
                        ('short_top_cell_rejections', replace(proof, top=(b'bad',)+proof.top[1:])),
                        ('missing_field_path_rejections', replace(proof, position=PositionProof((), ()))),
                        ('extra_field_path_rejections', replace(proof, position=replace(
                            proof.position, trees=proof.position.trees+(proof.position.trees[-1],)))),
                        ('wrong_old_value_rejections', replace(proof, entry=replace(proof.entry, value=value(-3)))),
                        ('wrong_entry_slot_rejections', replace(proof, entry=replace(proof.entry, slot=b))),
                        ('normal_extra_rollover_rejections', replace(proof, rollover_entries=(proof.entry,)))):
                    reject(verifier, slot, new_value, altered, expected_root, counts, name)
                for entry in old_page.entries[:old_header.prefix]:
                    if entry.slot == slot and entry.ordinal != old_header.selected(slot):
                        position = old_page.prove(old_header.prefix, entry.ordinal)
                        assert verify_position(old_header.root, old_header.prefix, entry.ordinal, entry, position)
                        stale = replace(proof, entry=entry, position=position)
                        reject(verifier, slot, new_value, stale, expected_root, counts,
                               'genuine_unselected_entry_rejections')
                        break

        assert verifier.advance(slot, new_value, proof, expected_root) == old_value
        assert verifier.root == writer.root
        oracle[slot] = new_value
        # Check every field, including untouched ones, under the computed root.
        page, header = writer.pages[-1], writer.current
        for field in range(b):
            ordinal = header.selected(field)
            entry = page.entries[ordinal]
            opening = page.prove(header.prefix, ordinal)
            assert entry.value == oracle[field] and entry.slot == field
            assert verify_position(header.root, header.prefix, ordinal, entry, opening)
            counts['complete_array_field_checks'] += 1
        if negative:
            reject(verifier, slot, new_value, proof, expected_root, counts, 'stale_transition_rejections')
        packets.append((slot, new_value, proof, expected_root, old_value))
        counts['accepted_transitions'] += 1

    # Each rollover follows B edits; no repeated-slot workload escapes its charge.
    assert rollover*b <= normal
    assert disclosed_entries <= 2*len(assignments)
    assert writer.ledger.calls-initial_calls == 4*normal+(3*b+1)*rollover
    counts['amortized_rollover_ledgers'] += 1
    counts['producer_update_hash_calls'] += writer.ledger.calls-initial_calls
    writer.pages = writer.headers = writer.current = None
    verifier = local.Verifier(profile, node, initial.commitment())
    for slot, new_value, proof, claimed, previous in packets:
        assert verifier.advance(slot, new_value, proof, claimed) == previous
        counts['detached_transition_replays'] += 1
    return dict(capacity=b, updates=len(assignments), normal=normal, rollovers=rollover,
                rollover_disclosed_entries=disclosed_entries,
                producer_update_hash_calls=4*normal+(3*b+1)*rollover)


def limit_check(counts):
    profile, node = local.Profile(value(9), 2), 17
    page, header = local.base(profile, node, local.LIMIT-1, (local.ZERO,)*2, HashLedger())
    selectors = header.selectors
    for slot in range(2):
        ordinal = len(page.entries)
        root = page.append(local.Entry(profile.context, node, header.page, ordinal, slot, value(slot)))
        selectors = profile.replace(selectors, slot, ordinal)
    full = replace(header, prefix=4, root=root, selectors=selectors)
    proof = local.Proof(full, rollover_entries=tuple(page.entries))
    verifier = local.Verifier(profile, node, full.commitment())
    reject(verifier, 0, value(11), proof, value(12), counts, 'page_counter_exhaustion_rejections')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('Assertions are part of this exact diagnostic; run without -O.')
    counts = Counter()
    # All field choices through a rollover at the small capacities.
    for b, length in ((1, 6), (2, 6), (4, 6)):
        for assignments in itertools.product(range(b), repeat=length):
            exercise(b, assignments, counts, False)
            counts['exhaustive_assignment_sequences'] += 1
    rng = random.Random(16112026)
    profiles = []
    for b in (1, 2, 4, 8, 16):
        assignments = [0 if i % 3 else rng.randrange(b) for i in range(160)]
        profiles.append(exercise(b, assignments, counts, True))
    limit_check(counts)
    result = dict(status='passed', counts=dict(counts), profiles=profiles,
                  already_validated_old_root_required=True,
                  cached_radix_implemented=False, full_raw_audit_implemented=False,
                  claims_complete_sota=False, claims_novelty=False, timing_run=False)
    text = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(text)
    print(text, end='')


if __name__ == '__main__':
    main()
