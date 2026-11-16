#!/usr/bin/env python3
"""Same-source FIFO/radix comparison, independent replay and old-cut checks."""

import argparse
from collections import Counter
from dataclasses import replace
import json
from pathlib import Path

import cached_binary_fifo as cached_index
import cached_fifo_raw as ordinary
import cached_raw_audit as candidate
import cached_row_blocks as blocks
import check_selective_raw as raw
import fifo_buffer_archive as fifo
import fifo_transition as transition
from check_cached_binary_fifo import image as index_image
from check_cached_raw_audit import manager_image, query_all
from demand_snapshot import ReplaySuite


def image(auditor):
    return (auditor.events, auditor.pending, auditor.poisoned, index_image(auditor.index),
            manager_image(auditor.raw), manager_image(auditor.rows), auditor.blocks.count,
            tuple(auditor.blocks.completed), manager_image(auditor.blocks.current),
            auditor.blocks.internal_hashes, auditor.blocks.max_internal_hashes)


def reject(auditor, packet, counts, name, **kwargs):
    before = image(auditor)
    assert auditor.advance(packet, **kwargs) is False, name
    assert image(auditor) == before, name
    counts[name] += 1


def blocked(auditor, counts):
    assert auditor.pending is not None
    try:
        auditor.checkpoint()
    except AssertionError:
        pass
    else:
        raise AssertionError('published a partial or poisoned source record')
    counts['partial_or_poisoned_publication_rejections'] += 1


def malformed(packet):
    update = packet.update
    yield replace(packet, update=replace(update, after=replace(update.after, root=b'\xff'*32)))
    yield replace(packet, update=replace(update, before=replace(update.before, rows=update.before.rows+1)))
    yield replace(packet, update=replace(update, frames=update.frames[:-1]))
    if packet.old is None:
        yield replace(packet, old=object())
        return
    old = packet.old
    yield replace(packet, old=replace(old, ordinal=old.ordinal+1))
    yield replace(packet, old=replace(old, slot=True))
    yield replace(packet, old=replace(old, row=replace(old.row, payload=old.row.payload+b' ')))
    body = json.loads(old.row.payload)
    body['head'] = '00'*32
    yield replace(packet, old=replace(old, row=replace(old.row, payload=raw.canonical(body))))
    yield replace(packet, old=replace(old, row=replace(old.row, profile=b'\0'*32)))
    yield replace(packet, old=replace(old, index=replace(old.index,
        frames=old.index.frames+(fifo.Frame(None, None, ()),))))
    yield replace(packet, old=None)


def source_state(role):
    raw_manager = getattr(role.raw, 'manager', role.raw)
    row_manager = getattr(role.rows, 'manager', role.rows)
    return (raw_manager.count, role.events, row_manager.count, raw_manager.root, row_manager.root)


def rows_agree(suite, producer, auditors, direct, direct_auditors, oracle, counts):
    assert source_state(producer) == source_state(direct) == source_state(oracle)
    assert producer.rows.items == direct.rows.items
    assert producer.current == direct.current == oracle.current
    for auditor in auditors:
        assert source_state(auditor) == source_state(oracle)
        assert auditor.rows.count == auditor.index.pin.rows == auditor.blocks.count
        assert auditor.index.pin.slots == len(oracle.current)
        for slot, row in enumerate(oracle.current):
            ordinal, payload = producer.bindings[slot]
            assert ordinal == oracle.index.last[slot] and payload == raw.canonical(row)
            actual, path = producer.index.read_current(slot)
            assert actual == ordinal == auditor.index.read(slot, path)
            assert auditor.blocks.read(ordinal, producer.blocks.open(ordinal)) == payload
            counts['independent_current_row_checks'] += 1
        assert not {'locator', 'current', 'bindings', 'history', 'postings'} & vars(auditor).keys()
        assert auditor.raw.archive is None and auditor.rows.archive is None
        auditor.raw.accounting()
        auditor.rows.accounting()
        auditor.index.check_cache()
        auditor.blocks.accounting()
        counts['separate_cache_and_source_state_checks'] += 1
    for auditor in direct_auditors:
        assert source_state(auditor) == source_state(oracle)
    counts['same_source_comparisons'] += 1


def exercise(cut, row_block_size, counts):
    source = raw.example_suite()
    profile = fifo.Profile(bits=16, digit_bits=1, pack=16, threshold=32)
    suite = ordinary.Suite(source, profile, row_block_size)
    direct_suite = candidate.Suite(source, 4)
    producer = ordinary.Producer(suite, raw.decode_labels, cut)
    auditors = [ordinary.Auditor(suite, raw.decode_labels, cut) for _ in range(suite.config['quorum'])]
    direct = candidate.Producer(direct_suite, raw.decode_labels, cut//2)
    direct_auditors = [candidate.Auditor(direct_suite, raw.decode_labels, cut//2)
                       for _ in range(suite.config['quorum'])]
    oracle = raw.Replay(ReplaySuite(source, 317), raw.decode_labels)
    certification, direct_certification = raw.Certification(suite), raw.Certification(direct_suite)
    reader = ordinary.Reader(suite, certification)
    cp = producer.prepare()
    certification.attest(cp, auditors)
    producer.accept(cp, certification)
    first = direct.prepare()
    direct_certification.attest(first, direct_auditors)
    direct.accept(first, direct_certification)
    checkpoints, blobs, labels_seen = [cp], [], set()
    # This full-state mirror is test-only and supplies authentic alternative
    # old-row proofs at each intermediate phase, never runtime audit state.
    mirror, mirror_blocks = cached_index.Writer(profile, cut), blocks.Provider(suite.block)
    mirror.append_proven(0)
    mirror_blocks.append(raw.canonical(raw.sentinel(suite.source_ctx)))
    for step in range(25):
        labels = [] if step % 6 == 0 else [b'common', bytes([step]), b'common', b'\0\xff']
        if step == 13:
            labels.extend(b'fanout-'+bytes([j]) for j in range(19))
        blob = raw.encode_record(labels, bytes([step])*((step % 5)*37))
        blobs.append(blob)
        labels_seen.update(labels)
        producer.append(blob)
        direct.append(blob)
        packets, direct_packets = producer.take_packets(), direct.take_packets()
        assert len(packets) == len(direct_packets)
        oracle.append(blob)
        for auditor in auditors+direct_auditors:
            auditor.begin(blob)
        for auditor in auditors:
            blocked(auditor, counts)
            before = image(auditor)
            try:
                auditor.begin(raw.encode_record([b'substitute']))
            except AssertionError:
                pass
            else:
                raise AssertionError('replaced a locked own-source record')
            assert image(auditor) == before
            counts['locked_source_substitution_rejections'] += 1
        for phase, (packet, direct_packet) in enumerate(zip(packets, direct_packets)):
            first = auditors[0]
            assert mirror.snapshot().pin == packet.update.before == first.index.pin
            payload = producer.rows.items[first.rows.count]
            row = json.loads(payload)
            for altered in malformed(packet):
                reject(first, altered, counts, 'malformed_phase_rejections')
            if packet.old is not None and mirror.slots > 1:
                wrong_slot = (packet.old.slot+1) % mirror.slots
                ordinal, path = mirror.read_current(wrong_slot)
                proof = ordinary.Old(wrong_slot, ordinal, path, mirror_blocks.open(ordinal))
                # Both components authenticate under this auditor's OLD state.
                assert first.index.read(wrong_slot, path) == ordinal
                assert first.blocks.read(ordinal, proof.row) == proof.row.payload
                reject(first, replace(packet, old=proof), counts, 'authenticated_wrong_gap_rejections')
            changes = []
            assert transition.compute(packet.update.before, row['slot'], packet.update.frames,
                                      changes=changes) == packet.update.after
            for fault in range(1, sum(c.level > cut for c in changes)+1):
                reject(first, packet, counts, 'semantic_commit_fault_rollbacks', fail_after=fault)
            for auditor in auditors:
                if auditor.pending.repair is not None:
                    counts['accepted_forced_repair_phases'] += 1
                assert auditor.advance(packet)
                if auditor.pending is not None:
                    blocked(auditor, counts)
                reject(auditor, packet, counts, 'stale_semantic_packet_rejections')
            for auditor in direct_auditors:
                assert auditor.advance(direct_packet)
            assert mirror.append_proven(row['slot']) == packet.update
            mirror_blocks.append(payload)
            if first.pending is not None and first.pending.repair is not None:
                wrong_next = packets[phase+2] if phase+2 < len(packets) else packet
                reject(first, wrong_next, counts, 'skipped_repair_rejections')
            counts['same_source_canonical_row_steps'] += 1
        assert all(a.pending is None and not a.poisoned for a in auditors+direct_auditors)
        rows_agree(suite, producer, auditors, direct, direct_auditors, oracle, counts)
        cp, direct_cp = producer.prepare(), direct.prepare()
        assert (cp.raw_count, cp.events, cp.rows, cp.slots, cp.raw_root, cp.row_root) == (
            direct_cp.raw_count, direct_cp.events, direct_cp.rows, direct_cp.slots,
            direct_cp.raw_root, direct_cp.row_root)
        certification.attest(cp, auditors)
        direct_certification.attest(direct_cp, direct_auditors)
        producer.accept(cp, certification)
        direct.accept(direct_cp, direct_certification)
        checkpoints.append(cp)
        counts['independently_certified_original_cuts'] += 1
    keys = [raw.key_for(suite.config['mapper_id'], label)
            for label in sorted(labels_seen | {b'never inserted'})]
    query_all(suite, producer, reader, checkpoints[::5]+checkpoints[-1:], blobs, keys, counts, 'live')
    costs = dict(index=producer.index.accounting(), row_blocks=producer.blocks.accounting(),
                 auditor_index_cache=auditors[0].index.check_cache(),
                 auditor_row_blocks=auditors[0].blocks.accounting(),
                 auditor_raw_source=auditors[0].raw.accounting(),
                 auditor_row_source=auditors[0].rows.accounting())
    producer.detach()
    direct.detach()
    auditors = direct_auditors = oracle = mirror = mirror_blocks = None
    query_all(suite, producer, reader, checkpoints, blobs, keys, counts, 'detached')
    return dict(binary_cut=cut, candidate_degree=4, candidate_cut=cut//2,
                row_block_size=row_block_size, raw_records=len(blobs), events=cp.events,
                rows=cp.rows, slots=cp.slots, original_cuts=len(checkpoints), costs=costs)


def source_binding_check(counts):
    suite = ordinary.Suite(raw.example_suite(),
        fifo.Profile(bits=16, digit_bits=1, pack=16, threshold=32), 16)
    producer = ordinary.Producer(suite, raw.decode_labels, 2)
    blob = raw.encode_record([], b'producer bytes')
    own = raw.encode_record([], b'independent different bytes')
    producer.append(blob)
    packets = producer.take_packets()
    cp = producer.prepare()
    auditors = [ordinary.Auditor(suite, raw.decode_labels, 2) for _ in range(suite.config['quorum'])]
    for auditor in auditors:
        auditor.begin(own)
        # Only the marker and its forced predecessor repair occur. Both old
        # reads still use the common genesis; each role computes its own row.
        for packet in packets:
            assert auditor.advance(packet)
        other = auditor.checkpoint()
        assert other.index == cp.index and other.events == cp.events
        assert other.raw_root != cp.raw_root and other.row_root != cp.row_root
        assert not auditor.accepts(cp)
        counts['same_ordinal_index_different_source_checks'] += 1
    certification = raw.Certification(suite)
    try:
        certification.attest(cp, auditors)
    except AssertionError:
        pass
    else:
        raise AssertionError('certified the index alone despite different source roots')
    assert not certification.accepted
    counts['joint_source_checkpoint_rejections'] += 1


def local_failure_check(counts):
    suite = ordinary.Suite(raw.example_suite(),
        fifo.Profile(bits=16, digit_bits=1, pack=16, threshold=32), 16)
    auditor, producer = ordinary.Auditor(suite, raw.decode_labels, 0), ordinary.Producer(suite, raw.decode_labels, 0)
    old = auditor.checkpoint()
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
    assert auditor.index.pin == packet.update.after and auditor.rows.count == packet.update.after.rows
    assert not auditor.accepts(old)
    blocked(auditor, counts)
    reject(auditor, packet, counts, 'poisoned_role_rejections')
    counts['post_commit_source_failure_poison_checks'] += 1

    # Also cover the gap between a successful callee commit and its return to
    # the source machine. An unexpected error cannot be treated as a rollback.
    auditor = ordinary.Auditor(suite, raw.decode_labels, 0)
    auditor.begin(blob)
    advance = auditor.index.advance

    def fail_after_index_commit(*args, **kwargs):
        assert advance(*args, **kwargs)
        raise RuntimeError('injected exception before index success returned')

    auditor.index.advance = fail_after_index_commit
    assert auditor.advance(packet) is False
    assert auditor.poisoned and auditor.index.pin == packet.update.after
    assert auditor.rows.count == packet.update.before.rows and not auditor.accepts(old)
    blocked(auditor, counts)
    reject(auditor, packet, counts, 'poisoned_role_rejections')
    counts['unexpected_index_exception_poison_checks'] += 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('Assertions are part of this diagnostic; run without -O.')
    counts = Counter()
    profiles = [exercise(cut, block_size, counts) for cut, block_size in ((0, 8), (2, 16), (10, 64))]
    source_binding_check(counts)
    local_failure_check(counts)
    result = dict(status='passed', profiles=profiles, counts=dict(counts),
                  independent_source_and_row_roots=True, ordinal_index_alone_is_not_source_binding=True,
                  auditor_has_no_full_key_or_row_dictionary=True, quorum_is_external_attestation_premise=True,
                  direct_all_version_archive=True, fks_implementation=False, native_durability_implemented=False,
                  claims_complete_sota=False, claims_novelty=False, timing_run=False)
    output = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(output)
    print(output, end='')


if __name__ == '__main__':
    main()
