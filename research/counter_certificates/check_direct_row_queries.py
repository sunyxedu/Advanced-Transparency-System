#!/usr/bin/env python3
"""Check original-cut latest/head proofs without RowLog or raw paths."""

import argparse
from collections import Counter
from dataclasses import replace
import json
from pathlib import Path

import cached_raw_audit as source
import check_selective_raw as raw
import direct_row_queries as direct
from check_cached_raw_audit import query_all
from demand_snapshot import ReplaySuite


def forbidden(*args, **kwargs):
    raise RuntimeError('direct latest must not call a global source proof or old-head adapter')


def input_records():
    records = [raw.encode_record([b'cold', b'\0\xff', b'hot'], b'first raw record')]
    for step in range(1, 32):
        labels = [] if step % 7 == 0 else [b'hot', bytes((step,)), b'hot']
        if step == 13:
            labels.extend(b'fanout/'+bytes((i,)) for i in range(11))
        records.append(raw.encode_record(labels, bytes((step,))*(step % 19)))
    records.extend(raw.encode_record([b'hot', b'hot'], bytes((i % 251,))) for i in range(256))
    return records


def exercise(degree, counts):
    suite = source.Suite(raw.example_suite(), degree)
    producer = source.Producer(suite, raw.decode_labels, 1)
    auditors = [source.Auditor(suite, raw.decode_labels, 1) for _ in range(suite.config['quorum'])]
    certification = raw.Certification(suite)
    oracle = raw.Replay(ReplaySuite(suite.original, 829), raw.decode_labels)
    reader, old_reader = direct.Reader(suite, certification), source.Reader(suite, certification)
    checkpoints, labels = [], {b'not yet present', b'cold', b'hot', b'\0\xff'}

    def publish():
        cp = producer.prepare()
        certification.attest(cp, auditors)
        producer.accept(cp, certification)
        assert cp.raw_root == oracle.raw.root and cp.row_root == oracle.rows.root
        checkpoints.append(cp)
        counts['independently_certified_original_cuts'] += 1

    publish()
    records = input_records()
    for i, blob in enumerate(records):
        labels.update(raw.decode_labels(blob))
        producer.append(blob)
        packets = producer.take_packets()
        for auditor in auditors:
            auditor.begin(blob)
        for packet in packets:
            for auditor in auditors:
                assert auditor.advance(packet)
                counts['accepted_source_row_phases'] += 1
        oracle.append(blob)
        assert producer.current == oracle.current
        if i < 32 or (i+1) % 32 == 0:
            publish()
    keys = sorted(raw.key_for(suite.config['mapper_id'], label) for label in labels)
    cold = raw.key_for(suite.config['mapper_id'], b'cold')
    # The unchanged general range/extension service remains available.
    query_all(suite, producer, old_reader, checkpoints[::16]+checkpoints[-1:],
              records, keys[::7]+[cold], counts, 'unchanged_service')
    producer.detach()
    auditors = oracle = None
    # Current state is gone. Historical arrays/helpers are real charged archives.
    assert producer.index is producer.current is producer.locator is producer.bindings is None
    producer.row_proof = producer.old_head = forbidden
    producer.rows.inclusion = producer.raw.inclusion = forbidden
    reader.row = reader.event = reader.old_head = forbidden
    cold_costs, previous = [], {}
    for cp in checkpoints:
        expected = raw.expanded(records[:cp.raw_count], suite)
        for key in keys:
            values = expected.get(key, [])
            proof = direct.prove_latest(producer, cp, key)
            assert reader.latest(cp, key, proof) == (bool(values), values[-1] if values else None)
            head = reader.head(cp, key, proof.key)
            assert head is not None and head['count'] == len(values)
            counts['detached_direct_latest'] += 1
            counts['detached_direct_heads'] += 1
            for start in sorted({0, cp.raw_count//2, cp.raw_count}):
                assert reader.suffix_absence(cp, key, start, proof) == (
                    not values or values[-1]['raw_position'] < start)
                counts['detached_direct_suffix_absence'] += 1
            row = json.loads(proof.key.payload)
            if values and row['kind'] == 'repair':
                counts['direct_latest_from_repaired_row'] += 1
            invalid_keys = [
                replace(proof.key, ordinal=cp.rows),
                replace(proof.key, ordinal=(proof.key.ordinal+1) % cp.rows),
                replace(proof.key, slot=True),
                replace(proof.key, slot=cp.slots),
                replace(proof.key, payload=proof.key.payload+b' '),
                replace(proof.key, payload=raw.canonical(dict(row, head='00'*32))),
                replace(proof.key, path=replace(proof.key.path, lower=proof.key.path.lower[:-1])),
            ]
            # At the one-row genesis, modulo one would not alter the ordinal.
            invalid_keys = [bad for bad in invalid_keys if bad != proof.key]
            for bad in invalid_keys:
                assert reader.head(cp, key, bad) is None
                assert reader.latest(cp, key, replace(proof, key=bad)) is None
                counts['wrong_current_row_binding_rejections'] += 1
            assert reader.latest(cp, key, dict(key=proof.key, record=proof.record)) is None
            counts['wrong_proof_type_rejections'] += 1
            if values:
                bad_records = [None, dict(proof.record, raw=proof.record['raw']+b'bad'),
                               dict(proof.record, raw_position=cp.raw_count),
                               dict(proof.record, label_ordinal=-1),
                               dict(proof.record, extra=0)]
            else:
                bad_records = [dict(event_position=0, raw_position=0,
                                    label_ordinal=0, raw=b'not a returned record')]
                counts['detached_direct_absent_keys'] += 1
            for bad in bad_records:
                assert reader.latest(cp, key, replace(proof, record=bad)) is None
                counts['wrong_raw_record_rejections'] += 1
            if key in previous:
                old_cp, old_proof = previous[key]
                assert old_cp.index.root != cp.index.root
                assert reader.latest(old_cp, key, proof) is None
                assert reader.latest(cp, key, old_proof) is None
                counts['cross_original_root_rejections'] += 2
                if old_proof.key.ordinal != proof.key.ordinal:
                    stale = replace(proof.key, ordinal=old_proof.key.ordinal,
                                    payload=old_proof.key.payload)
                    assert reader.latest(cp, key, replace(proof, key=stale)) is None
                    counts['genuine_stale_row_rejections'] += 1
            previous[key] = cp, proof
            if key == cold and cp.raw_count >= 32:
                path = proof.key.path.lower
                local_bodies = sum(len(p.position.lists)+len(p.position.trees) for p in path)
                assert len(path) == cp.index.height
                assert local_bodies <= len(path)*(2*(2*degree+1).bit_length()+2)
                cold_costs.append(dict(raw_records=cp.raw_count, rows=cp.rows, slots=cp.slots,
                                       ordinal=proof.key.ordinal, levels=len(path),
                                       local_proof_bodies=local_bodies,
                                       raw_and_row_inclusion_paths=0))
        altered = replace(cp, raw_root=b'\xff'*32)
        assert reader.latest(altered, keys[0], previous[keys[0]][1]) is None
        counts['uncertified_joint_checkpoint_rejections'] += 1
    assert len({c['slots'] for c in cold_costs}) == 1
    assert len({c['ordinal'] for c in cold_costs}) == 1
    assert len({c['levels'] for c in cold_costs}) == 1
    assert cold_costs[-1]['rows'] > cold_costs[0]['rows']+400
    counts['fixed_distinct_key_cold_tail_checks'] += len(cold_costs)
    return dict(degree=degree, raw_records=len(records), rows=cp.rows, slots=cp.slots,
                original_cuts=len(checkpoints), cold_tail=cold_costs,
                charged_archive_versions=len(producer.archive.objects),
                charged_binding_lookup_entries=len(producer.binding_ordinals))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('Assertions are part of this diagnostic; run without -O.')
    counts = Counter()
    profiles = [exercise(degree, counts) for degree in (2, 4, 16)]
    result = dict(status='passed', counts=dict(counts), profiles=profiles,
                  global_source_proof_calls_forbidden=True,
                  same_certification_and_source_checkpoint=True,
                  historical_lookup_oracles_remain_charged=True,
                  claims_complete_sota=False, claims_novelty=False, timing_run=False)
    output = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(output)
    print(output, end='')


if __name__ == '__main__':
    main()
