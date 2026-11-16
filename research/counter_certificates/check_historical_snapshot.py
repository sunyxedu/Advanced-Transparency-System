#!/usr/bin/env python3
"""Check own-source history projection and live anchor replacement, not speed."""

import argparse
from collections import Counter
from dataclasses import replace
import json
from pathlib import Path

import check_selective_raw as raw
import demand_snapshot as static
import historical_snapshot as live
from check_demand_snapshot import rejected


def sequences(size, prefix=(0,), slots=1):
    if len(prefix) == size:
        yield prefix
        return
    for slot in range(min(slots+1, 4)):
        yield from sequences(size, prefix+(slot,), max(slots, slot+1))


def journal_checks(counts):
    for size in range(1, 9):
        for assignments in sequences(size):
            journal = live.OrdinalHistory(16)
            expected, current = [], {}
            for slot in assignments:
                journal.assign(slot)
                current[slot] = journal.rows-1
                expected.append(tuple(current[s] for s in range(len(current))))
            for future in (False, True):
                if future:
                    for i in range(24):
                        journal.assign(i % len(journal.histories))
                    for _ in range(3):
                        journal.assign(len(journal.histories))
                for rows, values in enumerate(expected, 1):
                    before = journal.reads
                    assert journal.project(rows, len(values)) == values
                    frequencies = Counter(assignments[:rows])
                    bound = 2+sum(2*frequencies[s].bit_length()+2 for s in frequencies)
                    assert journal.reads-before <= bound
                    counts['exact_old_projections'] += 1
                    counts['prefix_local_read_bounds'] += 1
                    counts['old_projections_after_future_growth'] += int(future)
            assert journal.rows == sum(map(len, journal.histories)) == journal.appends
            counts['assignment_sequences'] += 1
            counts['journal_assignments'] += journal.rows

    journal = live.OrdinalHistory(4)
    for i in range(15):
        journal.assign(min(i, 1))
    rejected(lambda: journal.assign(0), counts, 'word_exhaustion_rejections')
    for slot, cut in ((True, 1), (-1, 1), (2, 2), (0, True), (0, 0), (0, 16), (1, 1)):
        rejected(lambda slot=slot, cut=cut: journal.last_before(slot, cut), counts,
                 'invalid_search_rejections')
    for cut, slots in ((2, 1), (1, 2), (1, True), (1, 0), (1, 3)):
        rejected(lambda cut=cut, slots=slots: journal.project(cut, slots), counts,
                 'invalid_projection_rejections')


def fixture(b, packing, counts):
    suite = raw.example_suite(b, packing, threshold=16)
    producer = raw.Producer(suite, raw.decode_labels)
    original_replays = [raw.Replay(suite, raw.decode_labels) for _ in range(3)]
    originals = raw.Certification(suite)
    roles = [live.OwnHistory(suite, raw.decode_labels, seed) for seed in (19, 31, 47, 83)]
    certs = live.Certification(suite, originals)
    catalog = live.BandVectors(suite, certs)
    view = live.View(producer, catalog)
    reader = static.Reader(suite, originals, certs)
    checkpoints, records, previous_roots = [], [], {}
    oracles = [{}]
    labels = [b'live:'+str(i).encode() for i in range(16)]
    special = [b'', b'null\0label', b'long/'+bytes(range(256))*4]
    key_labels = labels[:3]+[labels[7]]+special+[b'later:3', b'late/only', b'never']
    keys = [raw.key_for(suite.config['mapper_id'], label) for label in key_labels]

    def pin():
        cp = raw.publish(producer, original_replays, originals, counts)
        for role in roles:
            role.pin(cp)
        checkpoints.append(cp)
        return cp

    def build(cp):
        ingested = [role.ingested for role in roles]
        vector = roles[0].finish(cp)
        certs.attest(cp, vector.descriptor, roles[1:])
        assert [role.ingested for role in roles] == ingested
        identity = cp.identity(suite.p)
        if identity in previous_roots:
            assert previous_roots[identity] == vector.descriptor.root
            counts['identical_rebuild_roots'] += 1
        previous_roots[identity] = vector.descriptor.root
        expected = {}
        for ordinal, payload in enumerate(producer.rows.items[:cp.rows]):
            expected[json.loads(payload)['slot']] = ordinal
        assert len(expected) == cp.slots
        for slot, ordinal in expected.items():
            assert static.verify(suite, certs, cp, slot, vector.open(slot)) == ordinal
            counts['own_source_slot_agreements'] += 1
        vector.detach()
        catalog.install(cp, vector)
        # Tiny prefixes are exact-cut exceptions; all other band masses sum.
        ordinary = sum(v.binding.rows for key, anchor in catalog.bands.items()
                       if key[0] == 'band' for v in (catalog.vectors[anchor.identity(suite.p)],))
        assert ordinary < 4*max(2, checkpoints[-1].rows)
        assert catalog.entries <= sum(v.binding.rows for v in catalog.vectors.values())
        assert len(catalog.vectors) == len(catalog.bands)
        counts['live_builds'] += 1
        counts['retained_band_space_checks'] += 1

    def queries(cp, phase):
        selected = catalog.selected(cp)
        assert cp.rows <= selected.rows and (cp == selected or selected.rows < 2*cp.rows)
        expected_all = oracles[cp.raw_count]
        later_all = oracles[selected.raw_count]
        for key in keys:
            expected = expected_all.get(key, [])
            packet = view.latest(cp, key)
            assert reader.latest(cp, key, packet) == (bool(expected), expected[-1] if expected else None)
            counts[phase+'_latest_answers'] += 1
            counts['future_only_keys_excluded'] += int(not expected and key in later_all)
            for lo, hi in ((0, cp.raw_count), (cp.raw_count//2, cp.raw_count), (0, 0)):
                packet = view.range(cp, key, lo, hi)
                assert reader.range(cp, key, lo, hi, packet) == [
                    event for event in expected if lo <= event['raw_position'] < hi]
                counts[phase+'_range_answers'] += 1

    build(pin())
    for step in range(36):
        selected = [] if step % 6 == 0 else [labels[step % 16], labels[(3*step+1) % 16]]
        if step == 2:
            selected = labels+special+[b'', special[-1]]
        if step == 9:
            selected = [b'later:'+str(i).encode() for i in range(24)]
        if step == 19:
            selected = [b'late/only']
        record = raw.encode_record(selected, bytes([step, 0, 255])*(step+1))
        records.append(record)
        producer.append(record)
        for replay in original_replays:
            replay.append(record)
        for role in roles:
            role.append(record)
        oracles.append(raw.expanded(records, suite))
        cp = pin()
        try:
            catalog.selected(cp)
        except KeyError:
            counts['unmaterialized_live_cuts_detected'] += 1
        if cp.rows < suite.selective['freeze'] or step % 3 == 0 or step == 35:
            build(cp)
        for cut in sorted({0, 1, len(checkpoints)//2, max(0, len(checkpoints)-4), len(checkpoints)-1}):
            old = checkpoints[cut]
            try:
                catalog.selected(old)
            except KeyError:
                continue
            queries(old, 'during_ingestion')

    assert catalog.retirements > 0
    # The newest published anchor per band was not always materialized live.
    # Build it now from the retained journals, without any raw replay.
    newest = {}
    for cp in checkpoints:
        newest[catalog.band(cp)] = cp
    producer.detach()
    assert producer.index is producer.current is producer.locator is None
    assert not any(hasattr(view, name) for name in ('index', 'current', 'locator'))
    for role in roles:
        role.close()
        assert role.replay is None
    for cp in newest.values():
        build(cp)
    for cp in checkpoints:
        queries(cp, 'after_current_state_discarded')

    # Retired auxiliary roots are not required by the original-source-cut API.
    retired = set(previous_roots)-set(catalog.vectors)
    assert retired
    for identity in retired:
        assert identity not in catalog.vectors
    counts['retired_auxiliary_vectors'] += len(retired)
    counts['band_replacements'] += catalog.retirements
    counts['final_retained_vectors'] += len(catalog.vectors)
    counts['final_retained_vector_entries'] += catalog.entries
    counts['original_source_checkpoints'] += len(checkpoints)

    # All local histories agree with independently decoded original RowLog data.
    expected_histories = [[] for _ in range(checkpoints[-1].slots)]
    for ordinal, payload in enumerate(producer.rows.items):
        expected_histories[json.loads(payload)['slot']].append(ordinal)
    for role in roles:
        assert role.journal.histories == expected_histories
        assert role.ingested == len(records)
        assert role.journal.appends == checkpoints[-1].rows
        counts['all_role_journal_entries'] += role.journal.rows
        counts['all_role_raw_records_ingested_once'] += role.ingested
        counts['all_role_built_vector_entries'] += role.vector_entries
        counts['all_role_projection_word_reads'] += role.journal.reads

    cp = checkpoints[-1]
    descriptor = roles[0].finish(cp).descriptor
    for name, histories in (
            ('short_quorum_rejections', roles[1:3]),
            ('duplicate_role_rejections', [roles[1]]*3)):
        rejected(lambda histories=histories: certs.attest(cp, descriptor, histories), counts, name)
    rejected(lambda: roles[0].append(records[0]), counts, 'closed_ingestion_rejections')
    rejected(lambda: roles[0].pin(cp), counts, 'closed_pin_rejections')
    rejected(lambda: roles[0].close(), counts, 'double_close_rejections')
    bad = replace(descriptor, binding=replace(descriptor.binding, raw_root=b'\0'*32))
    rejected(lambda: certs.attest(cp, bad, roles[1:]), counts, 'false_source_binding_rejections')

    # A perfectly well-hashed vector with a stale ordinal must fail certification.
    entries = list(roles[0].journal.project(cp.rows, cp.slots))
    repeated = next(s for s, history in enumerate(expected_histories) if len(history) > 1)
    entries[repeated] = expected_histories[repeated][-2]
    wrong = static.Vector(descriptor.binding, entries)
    rejected(lambda: certs.attest(cp, wrong.descriptor, roles[1:]), counts,
             'hash_valid_stale_vectors_rejected')
    assert wrong.descriptor.identity not in certs.accepted

    # A role that did not bind the old source while ingesting cannot retroactively
    # treat today's managers as authentication of an arbitrary old checkpoint.
    missing = live.OwnHistory(suite, raw.decode_labels, 101)
    for record in records:
        missing.append(record)
    rejected(lambda: missing.finish(checkpoints[1]), counts, 'missing_old_binding_rejections')
    rejected(lambda: missing.pin(checkpoints[1]), counts, 'late_pin_mismatch_rejections')
    missing.pin(cp)
    rejected(lambda: missing.append(b'invalid raw'), counts, 'malformed_raw_rejections')
    rejected(lambda: missing.finish(cp), counts, 'poisoned_projection_rejections')
    rejected(lambda: missing.close(), counts, 'poisoned_close_rejections')

    differing = live.OwnHistory(suite, raw.decode_labels, 117)
    differing.append(raw.encode_record([], b'different source bytes'))
    rejected(lambda: differing.pin(checkpoints[1]), counts, 'wrong_own_raw_root_rejections')
    unpublished = replace(cp, raw_root=b'\0'*32)
    rejected(lambda: catalog.selected(unpublished), counts, 'unaccepted_original_rejections')
    old = next(old for old in checkpoints if old != catalog.selected(old))
    old_vector = roles[0].finish(old)
    certs.attest(old, old_vector.descriptor, roles[1:])
    rejected(lambda: catalog.install(old, old_vector), counts, 'anchor_regression_rejections')
    fresh_registry = live.Certification(suite, originals)
    untrusted = live.BandVectors(suite, fresh_registry)
    rejected(lambda: untrusted.install(cp, roles[0].finish(cp)), counts,
             'uncertified_install_rejections')
    counts['profiles'] += 1
    return dict(fanout=b, packing=packing, raw_records=len(records),
                original_checkpoints=len(checkpoints), assignments=cp.rows, slots=cp.slots,
                live_builds=catalog.installs, replacements=catalog.retirements,
                final_vectors=len(catalog.vectors), final_entries=catalog.entries,
                source_parsing_repeated_for_builds=False, all_current_states_discarded=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    counts = Counter()
    journal_checks(counts)
    profiles = [fixture(*p, counts) for p in ((4, 1), (8, 2))]
    result = dict(status='passed', counts=dict(counts), profiles=profiles,
                  certification_is_external_premise=True, timing_run=False,
                  original_physical_index_root_required=False,
                  claims_sota=False, claims_novelty=False)
    encoded = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(encoded)
    print(encoded, end='')


if __name__ == '__main__':
    main()
