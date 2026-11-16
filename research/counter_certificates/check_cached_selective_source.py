#!/usr/bin/env python3
"""Own-byte source phases, coupled rollback and detached historical queries."""

import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path

import cached_selective_index as index
import cached_selective_source as source
import check_selective_raw as raw
import current_value_refresh as copies
from check_cached_raw_audit import manager_image
from check_cached_selective_index import geometry, image as index_image, semantic
from check_current_row_shards import image as helper_image
from check_direct_row_queries import forbidden, input_records
from check_refreshed_fifo_raw import general_queries
from demand_snapshot import ReplaySuite
from linear_belt import Work


CONTEXT = sha256(b'cached-selective-own-source-diagnostic').digest()


def image(auditor):
    c = auditor.copies
    return (auditor.events, auditor.pending, auditor.poisoned, semantic(auditor.index),
            helper_image(auditor.helper), manager_image(auditor.raw), manager_image(auditor.rows),
            c.pin, manager_image(c.manager), c.copy_records, c.copy_joins, c.completed_rounds)


def reject(auditor, packet, counts, name, **kw):
    before = image(auditor)
    assert auditor.advance(packet, **kw) is False, name
    assert auditor.index.pending is None and image(auditor) == before, name
    counts[name] += 1


def malformed(packet):
    step, path = packet.source, packet.refresh
    yield replace(packet, refresh=None)
    yield replace(packet, refresh=replace(path, slot=path.slot+1))
    yield replace(packet, refresh=replace(path, old=b'\xff'*len(path.old)))
    yield replace(packet, source=replace(step, helper=replace(step.helper, slot=True)))
    yield replace(packet, source=replace(step, helper=replace(step.helper, profile=b'\xff'*32)))
    after = step.update.after
    bad = replace(after, root=replace(after.root, root=b'\xff'*len(after.root.root)))
    yield replace(packet, source=replace(step, update=replace(step.update, after=bad)))
    if step.old is None:
        yield replace(packet, source=replace(step, old=object()))
    else:
        yield replace(packet, source=replace(step, old=None))
        yield replace(packet, source=replace(step, old=replace(step.old, ordinal=step.old.ordinal+1)))
        yield replace(packet, source=replace(step, old=replace(step.old, payload=step.old.payload+b' ')))
    if step.update.bottom is not None:
        yield replace(packet, source=replace(step, update=replace(step.update, bottom=None)))
        bottom = step.update.bottom
        yield replace(packet, source=replace(step, update=replace(step.update,
            bottom=replace(bottom, owner=bottom.owner+1))))


def blocked(auditor, counts):
    try:
        auditor.checkpoint()
    except AssertionError:
        counts['partial_or_poisoned_publication_rejections'] += 1
    else:
        raise AssertionError('published a partial or poisoned source')


def exercise(b, t, cut, counts):
    original = raw.example_suite()
    p = index.Profile(CONTEXT, b, t, cut)
    suites = [source.Suite(original, p, a) for a in (0, 5)]
    writers = [source.Producer(s, raw.decode_labels) for s in suites]
    roles = [[source.Auditor(s, raw.decode_labels) for _ in range(s.config['quorum'])] for s in suites]
    certs = [raw.Certification(s) for s in suites]
    readers = [source.Reader(s, cert) for s, cert in zip(suites, certs)]
    oracle = raw.Replay(ReplaySuite(original, 877), raw.decode_labels)
    checkpoints, stale = [[], []], [{}, {}]
    labels = {b'not present', b'cold', b'hot'}

    def publish():
        pair = [writer.prepare() for writer in writers]
        assert pair[0] == pair[1] and pair[0].identity() == pair[1].identity()
        for cp, writer, aa, cert, saved in zip(pair, writers, roles, certs, checkpoints):
            cert.attest(cp, aa)
            writer.accept(cp, cert)
            assert cp.raw_root == oracle.raw.root and cp.row_root == oracle.rows.root
            saved.append(cp)
        key = raw.key_for(original.config['mapper_id'], b'cold')
        proof = writers[0].latest(pair[0], key)
        assert readers[0].latest(pair[0], key, proof) == readers[1].latest(pair[0], key, proof)
        counts['cross_private_cut_checkpoint_and_proof_checks'] += 1

    publish()
    records = input_records()
    records[13] = raw.encode_record(raw.decode_labels(records[13])+
        [b'selective-source-fanout/'+bytes((j,)) for j in range(80)], b'own large source event')
    for i, blob in enumerate(records):
        labels.update(raw.decode_labels(blob))
        if i == 32:
            for writer in writers:
                hot = raw.key_for(original.config['mapper_id'], b'hot')
                allowed = {writer.locator.locate(k).found.value.slot for k in (raw.MARKER, hot)}
                opener = writer.helper.open

                def hot_only(slot, opener=opener, allowed=allowed):
                    if slot not in allowed:
                        raise RuntimeError('digest refresh fetched a cold row body')
                    counts['legitimate_hot_source_body_reads'] += 1
                    return opener(slot)

                writer.helper.open = hot_only
        all_packets = []
        for writer, aa in zip(writers, roles):
            writer.append(blob)
            all_packets.append(writer.take_packets())
            for role in aa:
                role.begin(blob)
        assert len(all_packets[0]) == len(all_packets[1])
        for pair in zip(*all_packets):
            assert pair[0].source.update == pair[1].source.update
            assert pair[0].refresh.old == pair[1].refresh.old
            for packet, aa, previous in zip(pair, roles, stale):
                for bad in malformed(packet):
                    reject(aa[0], bad, counts, 'source_or_index_evidence_rollbacks')
                old = previous.get(packet.refresh.slot)
                if old is not None and old != packet.refresh:
                    reject(aa[0], replace(packet, refresh=old), counts, 'genuine_stale_refresh_rejections')
                previous[packet.refresh.slot] = packet.refresh
                if i < 4 or i % 47 == 0:
                    for fault in ('helper_root', 'after_helper'):
                        reject(aa[0], packet, counts, 'coupled_helper_index_rollbacks', fault=fault)
                    reject(aa[0], packet, counts, 'prepared_index_fault_rollbacks', index_fault='before_commit')
                for role in aa:
                    blocked(role, counts)
                    assert role.advance(packet)
                    assert role.index.pending is None and not role.poisoned
                    counts['accepted_own_source_phases'] += 1
                assert aa[0].index.pin == aa[-1].index.pin
        oracle.append(blob)
        assert writers[0].current == writers[1].current == oracle.current
        expected = dict(enumerate(oracle.index.last))
        for writer, aa in zip(writers, roles):
            assert index_image(writer.index) == expected
            assert writer.copies.copy_records == 2*writer.rows.count
            for role in aa:
                assert role.copies.pin == writer.copies.pin and role.index.pin == writer.index.pin
                assert role.helper.rows == role.rows.count == writer.rows.count
                assert role.pending is None and role.copies.manager.archive is None
                assert not {'current', 'locator', 'bindings', 'postings'} & vars(role).keys()
                assert all(n.store is None for n in role.index.nodes if type(n) is index.Leaf)
                geometry(role.index)
                counts['independent_current_rows_and_role_geometry'] += 1
        if i < 32 or (i+1) % 32 == 0:
            publish()
    keys = sorted(raw.key_for(original.config['mapper_id'], label) for label in labels)
    accounting, maxima = [], Counter()
    for suite, writer, aa, cert, reader, saved in zip(suites, writers, roles, certs, readers, checkpoints):
        accounting.append(dict(private_cut=suite.shards.cut, public_events=dict(writer.index.events),
            index_work=dict(aa[-1].index.work), refresh_work=dict(aa[-1].refresh_work),
            copies=writer.copies.archive_accounting(), helper=aa[-1].helper.accounting(),
            source_stats=dict(aa[-1].stats)))
        writer.detach()
        for entry in writer.archive.block_versions:
            if entry is not None:
                entry[0].pin = None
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
                counts['detached_original_latest'] += 1
                counts['detached_original_head_and_suffix'] += 2
                counts['detached_original_absence'] += int(not values)
                row, slot = proof.key['row'], proof.key['slot']
                work = Work()
                assert writer.copies.prove(cp.copies, slot, row['ordinal'], work) == row['copy']
                part, _ = copies.selection(suite.copies, cp.copies, slot, row['ordinal'])
                assert 2*part.used <= 2*cp.slots
                assert work.accounting()['metadata_steps'] <= 128*(2*cp.slots).bit_length()
                assert len(row['copy'].siblings) <= 2*(2*cp.slots).bit_length()+3
                maxima['copy_prefix_records'] = max(maxima['copy_prefix_records'], 2*part.used)
                maxima['copy_topology_steps'] = max(maxima['copy_topology_steps'], work.accounting()['metadata_steps'])
                for bad in (dict(row, ordinal=cp.rows), dict(row, payload=row['payload']+b' '),
                            dict(row, copy=replace(row['copy'], position=row['copy'].position ^ 1))):
                    assert reader.latest(cp, key, replace(proof, key=dict(proof.key, row=bad))) is None
                    counts['wrong_original_row_or_copy_rejections'] += 1
                bad_index = replace(proof.key['index'], pin=replace(cp.index, rows=cp.rows+1))
                assert reader.latest(cp, key, replace(proof, key=dict(proof.key, index=bad_index))) is None
                counts['wrong_original_index_pin_rejections'] += 1
                if values:
                    assert reader.latest(cp, key, replace(proof, record=None)) is None
                    assert reader.latest(cp, key, replace(proof, record=dict(proof.record, raw=proof.record['raw']+b'bad'))) is None
                    counts['wrong_returned_raw_rejections'] += 2
                else:
                    assert reader.latest(cp, key, replace(proof, record={})) is None
                    counts['spurious_record_rejections'] += 1
                if cp.raw_count >= 96 and key == raw.key_for(original.config['mapper_id'], b'cold'):
                    assert row['ordinal'] < 2*cp.slots and cp.rows > row['ordinal']+200
                    counts['old_cold_row_bounded_copy_topology'] += 1
            part = cp.copies.current
            for bad in (replace(cp, raw_root=b'\xff'*32), replace(cp, copies=replace(cp.copies,
                    current=replace(part, root=b'\xff'*32)))):
                assert reader.latest(bad, key, proof) is None
                counts['uncertified_joint_checkpoint_rejections'] += 1
    cp = checkpoints[0][-1]
    return dict(b=b, t=t, public_cut=cut, digest_bytes=p.digest_bytes, word_bytes=p.word_bytes,
        rows=cp.rows, slots=cp.slots, raw_records=cp.raw_count, original_cuts=len(checkpoints[0]),
        accounting=accounting, proof_maxima=dict(maxima))


def permanent_failures(counts):
    suite = source.Suite(raw.example_suite(), index.Profile(CONTEXT, 4, 1, 2), 2)
    for fault in ('after_index', 'after_copy'):
        writer, role = source.Producer(suite, raw.decode_labels), source.Auditor(suite, raw.decode_labels)
        blob = raw.encode_record([b'a'], b'own original bytes')
        writer.append(blob)
        role.begin(blob)
        packet = writer.take_packets()[0]
        assert not role.advance(packet, fault=fault) and role.poisoned
        assert not role.accepts(writer.prepare()) and not role.advance(packet)
        blocked(role, counts)
        counts['postcommit_failure_poisoning'] += 1


def source_disagreement(counts):
    suite = source.Suite(raw.example_suite(), index.Profile(CONTEXT, 4, 2, 4), 2)
    writers, groups, checkpoints = [], [], []
    for payload in (b'first source', b'different original bytes'):
        writer = source.Producer(suite, raw.decode_labels)
        aa = [source.Auditor(suite, raw.decode_labels) for _ in range(suite.config['quorum'])]
        blob = raw.encode_record([b'a', b'b'], payload)
        writer.append(blob)
        packets = writer.take_packets()
        for role in aa:
            role.begin(blob)
            assert all(role.advance(packet) for packet in packets)
        writers.append(writer); groups.append(aa); checkpoints.append(writer.prepare())
    a, b = checkpoints
    assert a.index == b.index and a.raw_root != b.raw_root and a.row_root != b.row_root
    assert a.copies != b.copies and a.identity() != b.identity()
    cert = raw.Certification(suite)
    try:
        cert.attest(a, groups[0][:-1]+groups[1][-1:])
    except AssertionError:
        assert not cert.accepted
        counts['different_own_sources_block_joint_certification'] += 1
    else:
        raise AssertionError('certified contradictory own inputs')
    cert.attest(a, groups[0]); writers[0].accept(a, cert)
    reader = source.Reader(suite, cert)
    key = raw.key_for(suite.config['mapper_id'], b'a')
    proof = writers[0].latest(a, key)
    row = proof.key['row']
    other = writers[1].rows.items[row['ordinal']]
    assert other != row['payload']
    assert reader.latest(a, key, replace(proof, key=dict(proof.key, row=dict(row, payload=other)))) is None
    counts['same_ordinal_other_source_body_rejections'] += 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('Assertions are part of this diagnostic; run without -O.')
    counts = Counter()
    profiles = [exercise(b, t, cut, counts) for b, t, cut in ((2, 1, 1), (4, 1, 2), (4, 2, 4))]
    assert any(a['public_events'].get('bottom_batches', 0) for p in profiles for a in p['accounting'])
    permanent_failures(counts)
    source_disagreement(counts)
    result = dict(status='passed', counts=dict(sorted(counts.items())), profiles=profiles,
        full_source_relation_diagnostic=True, durable_recovery_implemented=False,
        mixed_finite_hash_widths=True, uniform_security_instantiation=False,
        global_paths_forbidden_for_latest_head_absence=True,
        private_helper_cut_does_not_change_public_checkpoint=True,
        refresh_opens_only_digests=True, predecessor_maps_are_oracles=True,
        claims_complete_sota=False, claims_novelty=False, timing_run=False)
    output = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(output)
    print(output, end='')


if __name__ == '__main__':
    main()
