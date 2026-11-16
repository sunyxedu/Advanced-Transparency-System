#!/usr/bin/env python3
"""Current helper/public FIFO agreement, coupled commits and original cuts."""

import argparse
from collections import Counter
from dataclasses import replace
import json
from pathlib import Path

import cached_fifo_raw as old
import check_selective_raw as raw
import current_row_shards as shards
import fifo_buffer_archive as fifo
import sharded_fifo_raw as current
from check_cached_fifo_raw import source_state
from check_cached_raw_audit import manager_image, query_all
from check_current_row_shards import image as helper_image
from demand_snapshot import ReplaySuite


def image(auditor):
    return (auditor.events, auditor.pending, auditor.poisoned, auditor.index.pin, auditor.index.accepted,
            helper_image(auditor.helper), manager_image(auditor.raw), manager_image(auditor.rows))


def reject(auditor, packet, counts, name, **kwargs):
    before = image(auditor)
    assert not auditor.advance(packet, **kwargs), name
    assert image(auditor) == before, name
    counts[name] += 1


def blocked(auditor, counts):
    assert auditor.pending is not None
    try:
        auditor.checkpoint()
    except AssertionError:
        counts['partial_or_poisoned_publication_rejections'] += 1
    else:
        raise AssertionError('published an incomplete/poisoned source state')


def malformed(packet):
    yield replace(packet, update=replace(packet.update, after=replace(packet.update.after, root=b'\xff'*32)))
    yield replace(packet, update=replace(packet.update, frames=packet.update.frames[:-1]))
    yield replace(packet, helper=replace(packet.helper, profile=b'\xff'*32))
    yield replace(packet, helper=replace(packet.helper, slot=True))
    yield replace(packet, helper=replace(packet.helper, old=b'\xff'*32))
    yield replace(packet, helper=replace(packet.helper, siblings=packet.helper.siblings+(b'\0'*32,)))
    if packet.old is None:
        yield replace(packet, old=object())
    else:
        yield replace(packet, old=None)
        yield replace(packet, old=replace(packet.old, ordinal=packet.old.ordinal+1))
        yield replace(packet, old=replace(packet.old, payload=packet.old.payload+b' '))


def exercise(cut, counts):
    source = raw.example_suite()
    profile = fifo.Profile(bits=16, digit_bits=1, pack=16, threshold=32)
    suite, baseline_suite = current.Suite(source, profile, cut), old.Suite(source, profile, 16)
    producer, baseline = current.Producer(suite, raw.decode_labels), old.Producer(baseline_suite, raw.decode_labels, 2)
    auditors = [current.Auditor(suite, raw.decode_labels) for _ in range(suite.config['quorum'])]
    baseline_roles = [old.Auditor(baseline_suite, raw.decode_labels, 2) for _ in range(suite.config['quorum'])]
    oracle = raw.Replay(ReplaySuite(source, 467), raw.decode_labels)
    cert, baseline_cert = raw.Certification(suite), raw.Certification(baseline_suite)
    reader = current.Reader(suite, cert)
    cp, other = producer.prepare(), baseline.prepare()
    assert cp == other
    cert.attest(cp, auditors)
    baseline_cert.attest(other, baseline_roles)
    producer.accept(cp, cert)
    baseline.accept(other, baseline_cert)
    checkpoints, blobs, labels_seen = [cp], [], set()
    mirror = shards.Provider(suite.shards)
    mirror.assign(0, raw.canonical(raw.sentinel(suite.source_ctx)))
    stable_roots = stable_slots = None
    for step in range(25+256):
        labels = ([b'common', b'common'] if step >= 25 else
                  ([] if step % 6 == 0 else [b'common', bytes([step]), b'common', b'\0\xff']))
        if step == 13:
            labels.extend(b'fanout-'+bytes([j]) for j in range(19))
        blob = raw.encode_record(labels, bytes([step % 251])*((step % 5)*37))
        blobs.append(blob)
        labels_seen.update(labels)
        producer.append(blob)
        baseline.append(blob)
        packets, reference = producer.take_packets(), baseline.take_packets()
        assert len(packets) == len(reference)
        oracle.append(blob)
        for auditor in auditors+baseline_roles:
            auditor.begin(blob)
        for auditor in auditors:
            blocked(auditor, counts)
            before = image(auditor)
            try:
                auditor.begin(raw.encode_record([b'other source']))
            except AssertionError:
                pass
            else:
                raise AssertionError('changed the locked source record')
            assert image(auditor) == before
            counts['locked_source_substitution_rejections'] += 1
        thorough = step < 25 or step % 29 == 0
        stale_repair_path = None
        for phase, (packet, ordinary_packet) in enumerate(zip(packets, reference)):
            first = auditors[0]
            assert packet.update == ordinary_packet.update and first.index.pin == packet.update.before
            payload = producer.rows.items[first.rows.count]
            row = json.loads(payload)
            if thorough:
                for altered in malformed(packet):
                    reject(first, altered, counts, 'malformed_phase_rejections')
                for fault in ('helper_root', 'after_helper', 'after_index'):
                    reject(first, packet, counts, 'coupled_root_commit_rollbacks', fault=fault)
                if packet.old is not None and mirror.slots > 1:
                    wrong = mirror.open((packet.old.slot+1) % mirror.slots)
                    assert first.helper.read(wrong) == wrong.payload
                    reject(first, replace(packet, old=wrong), counts, 'authenticated_wrong_gap_rejections')
            if packet.old is None and stale_repair_path is not None:
                reject(first, replace(packet, helper=stale_repair_path), counts,
                       'pre_insertion_repair_path_rejections')
                stale_repair_path = None
            if (packet.old is not None and row['slot'] == mirror.slots and
                    packet.old.slot >> cut == row['slot'] >> cut):
                opening = packet.old
                stale_repair_path = shards.Path(opening.profile, opening.slot,
                    suite.shards.leaf(opening.slot, opening.ordinal, opening.payload), opening.siblings)
            for auditor in auditors:
                if auditor.pending.repair is not None:
                    counts['accepted_forced_repairs'] += 1
                assert auditor.advance(packet)
                if auditor.pending is not None:
                    blocked(auditor, counts)
                reject(auditor, packet, counts, 'stale_source_phase_rejections')
            for auditor in baseline_roles:
                assert auditor.advance(ordinary_packet)
            assert mirror.assign(row['slot'], payload) == packet.helper
            if first.pending is not None and first.pending.repair is not None:
                wrong_next = packets[phase+2] if phase+2 < len(packets) else packet
                reject(first, wrong_next, counts, 'skipped_repair_rejections')
            counts['same_public_fifo_row_steps'] += 1
        assert source_state(producer) == source_state(baseline) == source_state(oracle)
        assert producer.rows.items == baseline.rows.items and producer.current == oracle.current
        for auditor in auditors+baseline_roles:
            assert auditor.pending is None and not auditor.poisoned
            assert source_state(auditor) == source_state(oracle)
        for auditor in auditors:
            assert auditor.rows.count == auditor.helper.rows == auditor.index.pin.rows
            assert auditor.helper.slots == auditor.index.pin.slots == len(oracle.current)
            assert tuple(auditor.helper.roots) == tuple(root.digest for root in producer.helper.roots)
            assert not {'locator', 'current', 'bindings', 'postings', 'blocks'} & vars(auditor).keys()
            assert not hasattr(auditor.index, 'cache')
            assert auditor.raw.archive is None and auditor.rows.archive is None
            auditor.helper.accounting()
            counts['bounded_current_helper_state_checks'] += 1
        if step == 24:
            stable_slots, stable_roots = auditors[0].helper.slots, len(auditors[0].helper.roots)
        if step >= 25:
            assert (auditors[0].helper.slots, len(auditors[0].helper.roots)) == (stable_slots, stable_roots)
            counts['repeat_updates_without_root_array_growth'] += 1
        if step < 25 or (step-24) % 32 == 0:
            for auditor in auditors:
                for slot, expected in enumerate(oracle.current):
                    opening = producer.helper.open(slot)
                    assert opening.ordinal == oracle.index.last[slot]
                    assert auditor.helper.read(opening) == raw.canonical(expected)
                    counts['independent_current_row_checks'] += 1
            cp, other = producer.prepare(), baseline.prepare()
            assert cp == other
            cert.attest(cp, auditors)
            baseline_cert.attest(other, baseline_roles)
            producer.accept(cp, cert)
            baseline.accept(other, baseline_cert)
            checkpoints.append(cp)
            counts['identical_original_source_checkpoints'] += 1
    keys = [raw.key_for(suite.config['mapper_id'], label)
            for label in sorted(labels_seen | {b'never inserted'})]
    query_all(suite, producer, reader, checkpoints[::6]+checkpoints[-1:], blobs, keys, counts, 'live')
    costs = dict(current_helper=producer.helper.accounting(), auditor_helper=auditors[0].helper.accounting(),
                 public_fifo=producer.index.accounting(), original_raw_manager=auditors[0].raw.accounting(),
                 original_row_manager=auditors[0].rows.accounting(),
                 old_block_helper=baseline_roles[0].blocks.accounting())
    identities = [cp.identity().hex() for cp in checkpoints]
    producer.detach()
    baseline.detach()
    auditors = baseline_roles = oracle = mirror = None
    assert producer.helper is None and producer.current is None
    query_all(suite, producer, reader, checkpoints, blobs, keys, counts, 'detached')
    return dict(cut=cut, raw_records=len(blobs), events=cp.events, rows=cp.rows, slots=cp.slots,
                original_cuts=len(checkpoints), public_identities=identities, costs=costs)


def source_and_failure_checks(counts):
    profile = fifo.Profile(bits=16, digit_bits=1, pack=16, threshold=32)
    suite = current.Suite(raw.example_suite(), profile, 2)
    producer, different = current.Producer(suite, raw.decode_labels), current.Producer(suite, raw.decode_labels)
    blob, other_blob = raw.encode_record([], b'producer bytes'), raw.encode_record([], b'other bytes')
    producer.append(blob)
    different.append(other_blob)
    packets, own_packets = producer.take_packets(), different.take_packets()
    cp, other_cp = producer.prepare(), different.prepare()
    assert cp.index == other_cp.index and cp.raw_root != other_cp.raw_root and cp.row_root != other_cp.row_root
    roles = [current.Auditor(suite, raw.decode_labels) for _ in range(suite.config['quorum'])]
    for auditor in roles:
        auditor.begin(other_blob)
        for packet in own_packets:
            assert auditor.advance(packet)
        assert auditor.accepts(other_cp) and not auditor.accepts(cp)
        counts['same_index_different_source_checks'] += 1
    cert = raw.Certification(suite)
    try:
        cert.attest(cp, roles)
    except AssertionError:
        pass
    else:
        raise AssertionError('certified different original source roots')
    assert not cert.accepted
    counts['joint_source_checkpoint_rejections'] += 1
    for location in ('row_append', 'helper_commit_return'):
        auditor = current.Auditor(suite, raw.decode_labels)
        old_cp = auditor.checkpoint()
        auditor.begin(blob)
        if location == 'row_append':
            append = auditor.rows.append_leaf

            def fail(value):
                append(value)
                raise RuntimeError('after source append')

            auditor.rows.append_leaf = fail
        else:
            commit = auditor.helper.commit

            def fail(*args, **kwargs):
                commit(*args, **kwargs)
                raise RuntimeError('after private root commit before return')

            auditor.helper.commit = fail
        assert not auditor.advance(packets[0])
        assert auditor.poisoned and not auditor.accepts(old_cp)
        blocked(auditor, counts)
        reject(auditor, packets[0], counts, 'poisoned_role_rejections')
        counts['unexpected_local_failure_poison_checks'] += 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('Assertions are part of this diagnostic; run without -O.')
    counts = Counter()
    profiles = [exercise(cut, counts) for cut in (0, 2, 8)]
    assert all(p['public_identities'] == profiles[0]['public_identities'] for p in profiles)
    assert counts['pre_insertion_repair_path_rejections'] > 0
    source_and_failure_checks(counts)
    result = dict(status='passed', profiles=profiles, counts=dict(counts),
                  public_checkpoints_independent_of_private_cut=True,
                  current_helper_roots_depend_on_slots_not_rows=True,
                  private_helper_not_used_by_public_reader=True,
                  quorum_is_external_attestation_premise=True,
                  tuple_fifo_packets_retained_in_diagnostic=True,
                  native_durability_implemented=False, claims_complete_sota=False,
                  claims_novelty=False, timing_run=False)
    output = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(output)
    print(output, end='')


if __name__ == '__main__':
    main()
