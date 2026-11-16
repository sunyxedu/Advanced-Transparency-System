#!/usr/bin/env python3
"""Full own-source audit and detached latest queries through digest refresh."""

import argparse
from collections import Counter
from dataclasses import replace
import json
from pathlib import Path

import check_selective_raw as raw
import current_row_shards as shards
import current_value_refresh as copies
import fifo_buffer_archive as fifo
import refreshed_fifo_raw as refreshed
from check_cached_raw_audit import manager_image
from check_direct_row_queries import forbidden, input_records
from check_sharded_fifo_raw import image as source_image
from demand_snapshot import ReplaySuite
from linear_belt import Work


def image(auditor):
    c = auditor.copies
    return (source_image(auditor), c.pin, manager_image(c.manager), c.copy_records,
            c.copy_joins, c.completed_rounds, auditor.helper.captured)


def reject(auditor, packet, counts, name, **kwargs):
    before = image(auditor)
    assert auditor.advance(packet, **kwargs) is False
    assert image(auditor) == before
    counts[name] += 1


def general_queries(suite, writer, reader, checkpoints, records, keys, counts):
    for cp in checkpoints:
        expected = raw.expanded(records[:cp.raw_count], suite)
        for key in keys:
            values = expected.get(key, [])
            proof = writer.latest(cp, key)
            assert reader.latest(cp, key, proof) == (bool(values), values[-1] if values else None)
            counts['detached_general_latest'] += 1
            for x, y in sorted({(0, cp.raw_count), (0, 0),
                                (cp.raw_count//3, cp.raw_count),
                                (cp.raw_count//2, cp.raw_count//2)}):
                assert reader.range(cp, key, x, y, writer.range(cp, key, x, y)) == [
                    record for record in values if x <= record['raw_position'] < y]
                counts['detached_general_ranges'] += 1
        if cp.raw_count:
            for pos in sorted({0, cp.raw_count-1}):
                assert reader.positional(cp, pos, writer.positional(cp, pos)) == records[pos]
                counts['detached_general_positional'] += 1
    for old, new in zip(checkpoints, checkpoints[1:]):
        assert reader.extension(old, new, writer.extension(old, new)) is True
        counts['detached_general_extensions'] += 1


def exercise(digit_bits, counts):
    original = raw.example_suite()
    profile = fifo.Profile(bits=24, digit_bits=digit_bits, pack=8, threshold=(1 << digit_bits)*8)
    suites = [refreshed.Suite(original, profile, cut) for cut in (0, 5)]
    writers = [refreshed.Producer(suite, raw.decode_labels) for suite in suites]
    roles = [[refreshed.Auditor(suite, raw.decode_labels) for _ in range(suite.config['quorum'])]
             for suite in suites]
    certs = [raw.Certification(suite) for suite in suites]
    readers = [refreshed.Reader(suite, cert) for suite, cert in zip(suites, certs)]
    oracle = raw.Replay(ReplaySuite(original, 853), raw.decode_labels)
    checkpoints, stale = [[], []], [{}, {}]
    labels = {b'not present', b'cold', b'hot'}

    def publish():
        pair = [writer.prepare() for writer in writers]
        assert pair[0] == pair[1]
        for cp, writer, aa, cert, saved in zip(pair, writers, roles, certs, checkpoints):
            cert.attest(cp, aa)
            writer.accept(cp, cert)
            assert cp.raw_root == oracle.raw.root and cp.row_root == oracle.rows.root
            saved.append(cp)
        key = raw.key_for(original.config['mapper_id'], b'cold')
        proof = writers[0].latest(pair[0], key)
        assert readers[1].latest(pair[0], key, proof) == readers[0].latest(pair[0], key, proof)
        counts['cross_private_cut_public_proof_checks'] += 1
        counts['private_cut_independent_joint_checkpoints'] += 1

    publish()
    records = input_records()
    records[13] = raw.encode_record(raw.decode_labels(records[13])+
        [b'refresh-fanout/'+bytes((j,)) for j in range(80)], b'wide original index')
    for i, blob in enumerate(records):
        labels.update(raw.decode_labels(blob))
        if i == 32:
            for writer in writers:
                hot = raw.key_for(original.config['mapper_id'], b'hot')
                allowed = {writer.locator.locate(k).found.value.slot for k in (raw.MARKER, hot)}
                opener = writer.helper.open

                def hot_source_open(slot, opener=opener, allowed=allowed):
                    if slot not in allowed:
                        raise RuntimeError('refresh attempted to open a cold payload')
                    counts['legitimate_hot_source_body_reads'] += 1
                    return opener(slot)

                writer.helper.open = hot_source_open
        packets = []
        for writer, aa in zip(writers, roles):
            writer.append(blob)
            packets.append(writer.take_packets())
            for auditor in aa:
                auditor.begin(blob)
        assert len(packets[0]) == len(packets[1])
        for pair in zip(*packets):
            assert pair[0].source.update == pair[1].source.update
            assert pair[0].refresh.old == pair[1].refresh.old
            for packet, aa, old_paths, suite in zip(pair, roles, stale, suites):
                path = packet.refresh
                for bad in (None, replace(path, old=b'\xff'*profile.digest_bytes),
                            replace(path, slot=path.slot+1), replace(path, profile=b'\xff'*32)):
                    reject(aa[0], replace(packet, refresh=bad), counts, 'invalid_digest_refresh_rejections')
                previous = old_paths.get(path.slot)
                if previous is not None and previous != path:
                    reject(aa[0], replace(packet, refresh=previous), counts, 'genuine_stale_refresh_rejections')
                elif previous == path:
                    assert shards.fold(suite.shards, path.slot, path.old, path.siblings) == aa[0].helper.root(path.slot >> suite.shards.cut)
                    counts['valid_unchanged_refresh_path_reuses'] += 1
                old_paths[path.slot] = path
                if i < 3 or i % 47 == 0:
                    reject(aa[0], packet, counts, 'source_rollback_keeps_copy_round', fault='after_index')
                if i >= 32:
                    assert type(path) is shards.Path and not hasattr(path, 'payload')
                    counts['digest_only_refreshes_in_repeat_tail'] += 1
                for auditor in aa:
                    assert auditor.advance(packet)
                    assert auditor.helper.captured is None
                    counts['accepted_refreshed_source_phases'] += 1
        oracle.append(blob)
        assert writers[0].current == writers[1].current == oracle.current
        assert writers[0].copies.pin == writers[1].copies.pin
        for writer, aa in zip(writers, roles):
            assert writer.copies.copy_records == 2*writer.rows.count
            for auditor in aa:
                assert not auditor.poisoned and auditor.pending is None
                assert auditor.copies.pin == writer.copies.pin
                assert auditor.copies.manager.archive is None
                assert not {'current', 'locator', 'postings', 'bindings'} & vars(auditor).keys()
                auditor.copies.accounting()
                counts['own_source_copy_commitment_checks'] += 1
        if i < 32 or (i+1) % 32 == 0:
            publish()
    keys = sorted(raw.key_for(original.config['mapper_id'], label) for label in labels)
    accounting, proof_maxima = [], Counter()
    for suite, writer, aa, cert, reader, saved in zip(suites, writers, roles, certs, readers, checkpoints):
        accounting.append(dict(cut=suite.shards.cut, public_fifo=writer.index.accounting(),
            copies=writer.copies.archive_accounting(), clean_auditor=aa[-1].copies.accounting(),
            clean_refresh_work=dict(aa[-1].refresh_work), private_helper=aa[-1].helper.accounting()))
        writer.detach()
        general_queries(suite, writer, reader, saved[::8]+saved[-1:], records, keys[::11], counts)
        writer.row_proof = writer.old_head = forbidden
        writer.rows.inclusion = writer.raw.inclusion = forbidden
        reader.row = reader.event = reader.old_head = forbidden
        for cp in saved:
            expected = raw.expanded(records[:cp.raw_count], suite)
            for key in keys:
                values = expected.get(key, [])
                proof = writer.latest(cp, key)
                assert reader.latest(cp, key, proof) == (bool(values), values[-1] if values else None)
                head = reader.head(cp, key, proof.key)
                assert head is not None and head['count'] == len(values)
                assert reader.suffix_absence(cp, key, cp.raw_count, proof) is True
                counts['detached_refreshed_latest'] += 1
                counts['detached_refreshed_head_and_suffix'] += 2
                counts['detached_refreshed_absence'] += int(not values)
                row = proof.key['row']
                work = Work()
                assert writer.copies.prove(cp.copies, proof.key['slot'], row['ordinal'], work) == row['copy']
                part, _ = copies.selection(suite.copies, cp.copies, proof.key['slot'], row['ordinal'])
                assert 2*part.used <= 2*cp.slots
                assert work.accounting()['metadata_steps'] <= 128*(2*cp.slots).bit_length()
                assert len(row['copy'].siblings) <= 2*(2*cp.slots).bit_length()+3
                proof_maxima['copy_prefix_records'] = max(proof_maxima['copy_prefix_records'], 2*part.used)
                proof_maxima['copy_topology_steps'] = max(proof_maxima['copy_topology_steps'], work.accounting()['metadata_steps'])
                for bad in (dict(row, ordinal=cp.rows), dict(row, payload=row['payload']+b' '),
                            dict(row, copy=replace(row['copy'], position=row['copy'].position ^ 1))):
                    altered = replace(proof, key=dict(proof.key, row=bad))
                    assert reader.latest(cp, key, altered) is None
                    counts['wrong_original_row_or_copy_rejections'] += 1
                if values:
                    assert reader.latest(cp, key, replace(proof, record=None)) is None
                    assert reader.latest(cp, key, replace(proof,
                        record=dict(proof.record, raw=proof.record['raw']+b'bad'))) is None
                    counts['wrong_returned_raw_rejections'] += 2
                else:
                    assert reader.latest(cp, key, replace(proof, record={})) is None
                    counts['spurious_record_for_absence_rejections'] += 1
                if cp.raw_count >= 96 and key == raw.key_for(original.config['mapper_id'], b'cold'):
                    assert row['ordinal'] < 2*cp.slots and cp.rows > row['ordinal']+200
                    counts['old_cold_rows_with_bounded_copy_topology'] += 1
            assert reader.latest(replace(cp, raw_root=b'\xff'*32), key, proof) is None
            part = cp.copies.current
            altered = replace(cp, copies=replace(cp.copies, current=replace(part, root=b'\xff'*32)))
            assert reader.latest(altered, key, proof) is None
            counts['uncertified_source_or_copy_root_rejections'] += 2
    cp = checkpoints[0][-1]
    return dict(degree=profile.degree, rows=cp.rows, slots=cp.slots, raw_records=cp.raw_count,
                original_cuts=len(checkpoints[0]), accounting=accounting, proof_maxima=dict(proof_maxima))


def poisoned_copy(counts):
    suite = refreshed.Suite(raw.example_suite(), fifo.Profile(bits=24, digit_bits=2, pack=8, threshold=32), 2)
    writer, auditor = refreshed.Producer(suite, raw.decode_labels), refreshed.Auditor(suite, raw.decode_labels)
    blob = raw.encode_record([b'a'], b'own source')
    writer.append(blob)
    packet = writer.take_packets()[0]
    auditor.begin(blob)
    assert auditor.advance(packet, fail_after_copy=True) is False and auditor.poisoned
    assert auditor.helper.captured is None and not auditor.accepts(writer.prepare())
    try:
        auditor.checkpoint()
    except AssertionError:
        counts['postcommit_copy_failure_blocks_publication'] += 1
    else:
        raise AssertionError('poisoned copy state published')


def source_disagreement(counts):
    suite = refreshed.Suite(raw.example_suite(), fifo.Profile(bits=24, digit_bits=2, pack=8, threshold=32), 1)
    writers = [refreshed.Producer(suite, raw.decode_labels) for _ in range(2)]
    groups, checkpoints = [], []
    for writer, payload in zip(writers, (b'own', b'different own bytes')):
        blob = raw.encode_record([b'a', b'b'], payload)
        writer.append(blob)
        packets = writer.take_packets()
        aa = [refreshed.Auditor(suite, raw.decode_labels) for _ in range(suite.config['quorum'])]
        for role in aa:
            role.begin(blob)
            assert all(role.advance(packet) for packet in packets)
        groups.append(aa)
        checkpoints.append(writer.prepare())
    a, b = checkpoints
    assert a.index == b.index and a.raw_root != b.raw_root and a.row_root != b.row_root
    assert a.copies != b.copies
    certification = raw.Certification(suite)
    try:
        certification.attest(a, groups[0][:-1]+groups[1][-1:])
    except AssertionError:
        assert not certification.accepted
        counts['independent_source_disagreement_blocks_joint_certificate'] += 1
    else:
        raise AssertionError('certified different own sources')
    certification.attest(a, groups[0])
    writers[0].accept(a, certification)
    key = raw.key_for(suite.config['mapper_id'], b'a')
    reader = refreshed.Reader(suite, certification)
    proof = writers[0].latest(a, key)
    assert reader.latest(a, key, proof) is not None
    row = proof.key['row']
    other = writers[1].rows.items[row['ordinal']]
    assert other != row['payload']
    bad = replace(proof, key=dict(proof.key, row=dict(row, payload=other)))
    assert reader.latest(a, key, bad) is None
    counts['same_ordinal_other_source_body_rejections'] += 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('Assertions are part of this diagnostic; run without -O.')
    counts = Counter()
    profiles = [exercise(digit, counts) for digit in (1, 3, 4)]
    poisoned_copy(counts)
    source_disagreement(counts)
    result = dict(status='passed', counts=dict(counts), profiles=profiles,
        refresh_never_opens_cold_payloads=True, private_cut_does_not_change_public_checkpoint=True,
        global_source_paths_forbidden_for_direct_queries=True, actual_tuple_memory_charged=True,
        claims_complete_sota=False, claims_novelty=False, timing_run=False)
    output = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(output)
    print(output, end='')


if __name__ == '__main__':
    main()
