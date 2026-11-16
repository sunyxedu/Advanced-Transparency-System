#!/usr/bin/env python3
"""Independent raw replay, phase failures and original-source query checks."""

import argparse
from collections import Counter
from dataclasses import replace
import json
from pathlib import Path

import cached_raw_audit as cached
import cached_selector_radix as radix
import check_selective_raw as raw
from check_cached_selector_radix import audit_image
from demand_snapshot import ReplaySuite


def manager_image(manager):
    return (manager.count, manager.root, repr(manager.peaks.items), repr(manager.regions.items),
            tuple(manager.pairs), tuple(manager.peaks.free), tuple(manager.regions.free),
            manager.head, manager.last_region, manager.joins)


def image(auditor):
    return (auditor.events, auditor.pending, auditor.poisoned, audit_image(auditor.index),
            manager_image(auditor.raw), manager_image(auditor.rows))


def reject(auditor, packet, counts, name, **kwargs):
    before = image(auditor)
    assert auditor.advance(packet, **kwargs) is False, name
    assert image(auditor) == before, name
    counts[name] += 1


def publication_blocked(auditor, counts):
    assert auditor.pending is not None
    try:
        auditor.checkpoint()
    except AssertionError:
        pass
    else:
        raise AssertionError('published a partial raw record')
    counts['partial_record_publication_rejections'] += 1


def malformed(packet):
    yield replace(packet, update=replace(packet.update, after=replace(
        packet.update.after, root=b'\xff'*32)))
    yield replace(packet, update=replace(packet.update, before=replace(
        packet.update.before, writes=packet.update.before.writes+1)))
    if packet.old is not None:
        old = packet.old
        yield replace(packet, old=replace(old, ordinal=old.ordinal+1))
        yield replace(packet, old=replace(old, payload=old.payload+b' '))
        body = json.loads(old.payload)
        body['head'] = '00'*32
        yield replace(packet, old=replace(old, payload=raw.canonical(body)))
        yield replace(packet, old=None)
    else:
        yield replace(packet, old=object())


def rows_agree(suite, producer, auditor, oracle, counts):
    assert (oracle.raw.count, oracle.events, oracle.rows.count, len(oracle.current),
            oracle.raw.root, oracle.rows.root) == (
                auditor.raw.count, auditor.events, auditor.rows.count, auditor.index.state.length,
                auditor.raw.root, auditor.rows.root)
    assert oracle.current == producer.current
    assert oracle.index.rows == oracle.rows.count
    for slot, row in enumerate(oracle.current):
        ordinal, payload = producer.bindings[slot]
        assert ordinal == oracle.index.last[slot] and payload == raw.canonical(row)
        proof = producer.index.read_current(slot, auditor.index.cut)
        assert auditor.index.read(slot, proof) == cached.binding(suite, ordinal, payload)
        counts['independent_current_row_checks'] += 1
    # No full-state replay or key dictionary is present in a runtime auditor.
    assert not {'locator', 'current', 'bindings', 'history', 'postings'} & vars(auditor).keys()
    assert auditor.raw.archive is None and auditor.rows.archive is None
    auditor.raw.accounting()
    auditor.rows.accounting()
    auditor.index.check_cache()
    counts['bounded_auditor_state_checks'] += 1


def query_all(suite, producer, reader, checkpoints, blobs, keys, counts, phase):
    for cp in checkpoints:
        oracle = raw.expanded(blobs[:cp.raw_count], suite)
        for key in keys:
            expected = oracle.get(key, [])
            proof = producer.latest(cp, key)
            answer = reader.latest(cp, key, proof)
            assert answer == (bool(expected), expected[-1] if expected else None)
            counts[phase+'_latest'] += 1
            for x, y in sorted({(0, cp.raw_count), (0, 0),
                                (cp.raw_count//3, cp.raw_count),
                                (cp.raw_count//2, cp.raw_count//2)}):
                result = reader.range(cp, key, x, y, producer.range(cp, key, x, y))
                assert result == [record for record in expected if x <= record['raw_position'] < y]
                counts[phase+'_ranges'] += 1
            assert reader.suffix_absence(cp, key, cp.raw_count, proof) is True
            if expected:
                corrupt = dict(proof, record=dict(proof['record'], raw=proof['record']['raw']+b'bad'))
                assert reader.latest(cp, key, corrupt) is None
                counts['corrupt_query_records_rejected'] += 1
        if cp.raw_count:
            for position in sorted({0, cp.raw_count-1}):
                assert reader.positional(cp, position, producer.positional(cp, position)) == blobs[position]
                counts[phase+'_positional'] += 1
    for old, new in zip(checkpoints, checkpoints[1:]):
        assert reader.extension(old, new, producer.extension(old, new)) is True
        counts[phase+'_extensions'] += 1


def exercise(degree, cut, counts):
    suite = cached.Suite(raw.example_suite(), degree)
    producer = cached.Producer(suite, raw.decode_labels, cut)
    auditors = [cached.Auditor(suite, raw.decode_labels, cut) for _ in range(suite.config['quorum'])]
    oracle = raw.Replay(ReplaySuite(suite.original, 101), raw.decode_labels)
    certification = raw.Certification(suite)
    reader = cached.Reader(suite, certification)
    cp = producer.prepare()
    certification.attest(cp, auditors)
    producer.accept(cp, certification)
    checkpoints, blobs, all_labels = [cp], [], set()
    packets_seen = 0
    for step in range(25):
        labels = [] if step % 6 == 0 else [b'common', bytes([step]), b'common', b'\0\xff']
        if step == 13:
            labels.extend(b'fanout-'+bytes([j]) for j in range(19))
        blob = raw.encode_record(labels, bytes([step])*((step % 5)*37))
        all_labels.update(labels)
        blobs.append(blob)
        producer.append(blob)
        packets = producer.take_packets()
        oracle.append(blob)
        for auditor in auditors:
            auditor.begin(blob)
            publication_blocked(auditor, counts)
            before = image(auditor)
            try:
                auditor.begin(raw.encode_record([b'substitute']))
            except AssertionError:
                pass
            else:
                raise AssertionError('replaced an in-progress own record')
            assert image(auditor) == before
            counts['locked_source_substitution_rejections'] += 1
        for index, packet in enumerate(packets):
            first = auditors[0]
            for altered in malformed(packet):
                reject(first, altered, counts, 'malformed_phase_rejections')
            if packet.old is not None and packet.update.before.length > 1:
                selected = json.loads(packet.old.payload)['slot']
                wrong_slot = (selected+1) % packet.update.before.length
                state = packet.update.before
                proof = producer.archive.prove(state, wrong_slot)
                leaf = radix.verify_read(suite.radix, state, wrong_slot, proof)
                ordinal = producer.binding_ordinals[leaf]
                old = cached.RowOpening(ordinal, producer.rows.items[ordinal],
                    radix.Read(proof.lower[:min(cut, state.height)]))
                reject(first, replace(packet, old=old), counts, 'authenticated_wrong_gap_rejections')
            for fault in range(1, packet.update.after.height-min(cut, packet.update.after.height)+1):
                reject(first, packet, counts, 'semantic_phase_commit_fault_rollbacks', fail_after=fault)
            for auditor in auditors:
                was_repair = auditor.pending.repair is not None
                assert auditor.advance(packet)
                if was_repair:
                    counts['accepted_repair_phases'] += 1
                auditor.index.check_cache()
                if auditor.pending is not None:
                    publication_blocked(auditor, counts)
                reject(auditor, packet, counts, 'stale_semantic_packet_rejections')
            if first.pending is not None and first.pending.repair is not None:
                wrong_next = packets[index+2] if index+2 < len(packets) else packet
                reject(first, wrong_next, counts, 'skipped_repair_rejections')
            packets_seen += 1
        assert all(a.pending is None and not a.poisoned for a in auditors)
        for auditor in auditors:
            rows_agree(suite, producer, auditor, oracle, counts)
        cp = producer.prepare()
        certification.attest(cp, auditors)
        producer.accept(cp, certification)
        assert all(a.checkpoint() == cp for a in auditors)
        checkpoints.append(cp)
        counts['independently_certified_original_cuts'] += 1
    keys = [raw.key_for(suite.config['mapper_id'], label)
            for label in sorted(all_labels | {b'never inserted'})]
    query_all(suite, producer, reader, checkpoints[::5]+checkpoints[-1:], blobs,
              keys, counts, 'live')
    cache = auditors[0].index.check_cache()
    source_managers = [auditors[0].raw.accounting(), auditors[0].rows.accounting()]
    provider_versions = len(producer.archive.objects)
    producer.detach()
    # Read every original cut after discarding the provider's current index,
    # full current dictionary, current source managers, and all audit roles.
    auditors = oracle = None
    query_all(suite, producer, reader, checkpoints, blobs, keys, counts, 'detached')
    return dict(degree=degree, cut=cut, raw_records=len(blobs), events=cp.events,
                rows=cp.rows, slots=cp.slots, transmitted_row_steps=packets_seen,
                original_cuts=len(checkpoints), provider_versions=provider_versions,
                current_auditor_cache=cache, current_source_managers=source_managers)


def independent_source_checks(counts):
    suite = cached.Suite(raw.example_suite(), 4)
    blob = raw.encode_record([b'a', b'b'], b'own bytes')
    producer = cached.Producer(suite, raw.decode_labels, 1)
    producer.append(blob)
    first = producer.take_packets()[0]
    for mapper, own in ((raw.decode_labels, raw.encode_record([b'a', b'b'], b'other bytes')),
                        (lambda payload: raw.decode_labels(payload)[:1], blob)):
        auditor = cached.Auditor(suite, mapper, 1)
        auditor.begin(own)
        reject(auditor, first, counts, 'independent_source_disagreement_rejections')
        assert auditor.events == 0 and auditor.rows.count == 1


def local_failure_check(counts):
    suite = cached.Suite(raw.example_suite(), 4)
    auditor = cached.Auditor(suite, raw.decode_labels, 0)
    old = auditor.checkpoint()
    producer = cached.Producer(suite, raw.decode_labels, 0)
    blob = raw.encode_record([])
    producer.append(blob)
    packet = producer.take_packets()[0]
    auditor.begin(blob)
    append = auditor.rows.append_leaf

    def fail_after_source_mutation(leaf):
        append(leaf)
        raise RuntimeError('injected local source-manager failure')

    auditor.rows.append_leaf = fail_after_source_mutation
    assert auditor.advance(packet) is False
    assert auditor.poisoned and auditor.pending is not None
    assert auditor.index.state == packet.update.after
    assert auditor.rows.count == packet.update.after.writes
    assert not auditor.accepts(old)
    publication_blocked(auditor, counts)
    reject(auditor, packet, counts, 'poisoned_role_rejections')
    counts['post_commit_local_failure_poison_checks'] += 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('Assertions are part of this diagnostic; run without -O.')
    counts = Counter()
    profiles = [exercise(degree, cut, counts) for degree, cut in ((2, 0), (4, 1), (8, 9))]
    independent_source_checks(counts)
    local_failure_check(counts)
    result = dict(status='passed', profiles=profiles, counts=dict(counts),
                  auditor_has_no_full_row_or_key_dictionary=True,
                  quorum_is_external_attestation_premise=True,
                  direct_all_version_archive=True, native_durability_implemented=False,
                  claims_complete_sota=False, claims_novelty=False, timing_run=False)
    text = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(text)
    print(text, end='')


if __name__ == '__main__':
    main()
