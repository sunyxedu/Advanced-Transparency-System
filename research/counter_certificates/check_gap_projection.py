#!/usr/bin/env python3
"""Own-source gap projection, detached old absence and unchanged service."""

import argparse
from bisect import bisect_left
from collections import Counter
from dataclasses import replace
import json
from pathlib import Path

import check_selective_raw as raw
import fifo_buffer_archive as fifo
import gap_projection as projected
from check_cached_raw_audit import manager_image
from check_direct_row_queries import forbidden, input_records
from check_sharded_fifo_raw import image as source_image
from demand_snapshot import ReplaySuite


class LiteralGaps:
    """Test oracle: scan normalized raw keys and insert into a plain sorted list."""
    def __init__(self, suite):
        self.suite, self.ordered, self.slots = suite, [], {}
        self.current = [(None, None)]
        self.rows = [projected.gap(suite, 0, None, None)]

    def append(self, blob):
        keys = sorted({raw.key_for(self.suite.config['mapper_id'], label)
                       for label in raw.decode_labels(blob)})
        for key in [raw.MARKER]+keys:
            if key in self.slots:
                continue
            where = bisect_left(self.ordered, key)
            previous = self.ordered[where-1] if where else None
            successor = self.ordered[where] if where < len(self.ordered) else None
            slot, predecessor = len(self.current), 0 if previous is None else self.slots[previous]
            self.current.append((key, successor))
            self.current[predecessor] = previous, key
            self.rows.extend((projected.gap(self.suite, slot, key, successor),
                              projected.gap(self.suite, predecessor, previous, key)))
            self.slots[key] = slot
            self.ordered.insert(where, key)


def image(auditor):
    return source_image(auditor), manager_image(auditor.gaps), auditor.gap_index.pin, auditor.gap_index.accepted


def reject(auditor, packet, counts, name, **kwargs):
    before = image(auditor)
    assert auditor.advance(packet, **kwargs) is False
    assert image(auditor) == before
    counts[name] += 1


def check_full_service(suite, writer, reader, checkpoints, records, keys, counts):
    for cp in checkpoints:
        expected = raw.expanded(records[:cp.raw_count], suite)
        for key in keys:
            values = expected.get(key, [])
            proof = writer.latest(cp, key)
            assert reader.latest(cp, key, proof) == (bool(values), values[-1] if values else None)
            counts['unchanged_service_latest'] += 1
            assert reader.suffix_absence(cp, key, cp.raw_count, proof) is True
            assert reader.latest(cp, key, replace(proof, kind='unknown')) is None
            if values:
                assert proof.kind == 'row'
                body = proof.proof
                bad = dict(body, record=dict(body['record'], raw=body['record']['raw']+b'bad'))
                assert reader.latest(cp, key, replace(proof, proof=bad)) is None
                counts['wrong_latest_record_rejections'] += 1
            for x, y in sorted({(0, cp.raw_count), (0, 0),
                                (cp.raw_count//3, cp.raw_count),
                                (cp.raw_count//2, cp.raw_count//2)}):
                answer = reader.range(cp, key, x, y, writer.range(cp, key, x, y))
                assert answer == [record for record in values if x <= record['raw_position'] < y]
                counts['unchanged_service_ranges'] += 1
        if cp.raw_count:
            for pos in sorted({0, cp.raw_count-1}):
                assert reader.positional(cp, pos, writer.positional(cp, pos)) == records[pos]
                counts['unchanged_service_positional'] += 1
    for old, new in zip(checkpoints, checkpoints[1:]):
        assert reader.extension(old, new, writer.extension(old, new)) is True
        counts['unchanged_service_extensions'] += 1


def exercise(digit_bits, counts):
    original = raw.example_suite()
    profile = fifo.Profile(bits=24, digit_bits=digit_bits, pack=8, threshold=(1 << digit_bits)*8)
    suites = [projected.Suite(original, profile, cut) for cut in (0, 5)]
    writers = [projected.Producer(suite, raw.decode_labels) for suite in suites]
    roles = [[projected.Auditor(suite, raw.decode_labels) for _ in range(suite.config['quorum'])]
             for suite in suites]
    certs = [raw.Certification(suite) for suite in suites]
    readers = [projected.Reader(suite, cert) for suite, cert in zip(suites, certs)]
    oracle = raw.Replay(ReplaySuite(original, 839), raw.decode_labels)
    gaps = LiteralGaps(suites[0])
    checkpoints, labels = [[], []], {b'not yet present', b'cold', b'hot'}
    projection_tail = None

    def publish():
        pair = [writer.prepare() for writer in writers]
        assert pair[0] == pair[1]
        for cp, writer, aa, cert, saved in zip(pair, writers, roles, certs, checkpoints):
            cert.attest(cp, aa)
            writer.accept(cp, cert)
            assert cp.gap_index.rows == 2*cp.slots-1 <= cp.rows
            assert cp.raw_root == oracle.raw.root and cp.row_root == oracle.rows.root
            saved.append(cp)
        counts['cut_independent_joint_checkpoints'] += 1

    publish()
    records = input_records()
    records[13] = raw.encode_record(raw.decode_labels(records[13])+
        [b'projection-fanout/'+bytes((i,)) for i in range(80)], b'wide projection flush')
    for i, blob in enumerate(records):
        labels.update(raw.decode_labels(blob))
        packets = []
        for writer, aa in zip(writers, roles):
            writer.append(blob)
            packets.append(writer.take_packets())
            for auditor in aa:
                auditor.begin(blob)
        assert len(packets[0]) == len(packets[1])
        for pair in zip(*packets):
            assert pair[0].source.update == pair[1].source.update and pair[0].gap == pair[1].gap
            for packet, aa in zip(pair, roles):
                if packet.gap is not None:
                    reject(aa[0], replace(packet, gap=None), counts, 'missing_projection_rejections')
                    reject(aa[0], replace(packet, gap=replace(packet.gap,
                        after=replace(packet.gap.after, root=b'\xff'*32))), counts,
                        'wrong_projection_root_rejections')
                elif i % 23 == 0:
                    reject(aa[0], replace(packet, gap=object()), counts, 'extra_projection_rejections')
                if i < 3 or i % 47 == 0:
                    reject(aa[0], packet, counts, 'coupled_source_fault_rollbacks', fault='after_index')
                for auditor in aa:
                    assert auditor.advance(packet)
                    counts['accepted_full_source_phases'] += 1
                    if auditor.pending is not None and auditor.pending.repair is not None:
                        try:
                            auditor.checkpoint()
                        except AssertionError:
                            counts['partial_gap_repair_publication_rejections'] += 1
                        else:
                            raise AssertionError('published before forced predecessor repair')
        oracle.append(blob)
        gaps.append(blob)
        for writer, aa in zip(writers, roles):
            assert writer.current == oracle.current and writer.gaps.items == gaps.rows
            for auditor in aa:
                assert not auditor.poisoned and auditor.pending is None
                assert auditor.gaps.root == writer.gaps.manager.root
                assert auditor.gap_index.pin == writer.gap_index.snapshot().pin
                assert auditor.gaps.count == len(gaps.rows) == 2*len(gaps.current)-1
                assert auditor.gaps.archive is None
                assert not {'current', 'locator', 'bindings', 'postings'} & vars(auditor).keys()
                auditor.gaps.accounting()
                counts['independent_gap_projection_checks'] += 1
        state = writers[0].gaps.manager.root, writers[0].gap_index.snapshot().pin
        if i == 31:
            projection_tail = state
        elif i >= 32:
            assert state == projection_tail
            counts['repeat_events_preserve_both_projection_roots'] += 1
        if i < 32 or (i+1) % 32 == 0:
            publish()
    keys = sorted(raw.key_for(original.config['mapper_id'], label) for label in labels)
    accounting = []
    for suite, writer, aa, cert, reader, saved in zip(suites, writers, roles, certs, readers, checkpoints):
        check_full_service(suite, writer, reader, saved[::16]+saved[-1:], records, keys[::7], counts)
        ledger = writer.gap_index.accounting()
        assert ledger['flushes'] > 0 and ledger['child_receives'] > 0
        accounting.append(dict(provider_projection=ledger,
                               clean_auditor_projection_work=dict(aa[-1].gap_index.work),
                               auditor_gap_manager=aa[-1].gaps.accounting(),
                               gap_records=writer.gaps.count,
                               gap_payload_bytes=sum(map(len, writer.gaps.items))))
        writer.detach()
        writer.row_proof = writer.old_head = forbidden
        writer.rows.inclusion = writer.raw.inclusion = forbidden
        reader.row = reader.event = reader.old_head = forbidden
        previous_absences = {}
        for cp in saved:
            expected = raw.expanded(records[:cp.raw_count], suite)
            for key in keys:
                if key in expected:
                    if key in previous_absences:
                        old_cp, old_proof = previous_absences[key]
                        assert reader.absence(old_cp, key, old_proof) is True
                        assert reader.absence(cp, key, old_proof) is None
                        counts['future_key_cannot_reuse_old_absence'] += 1
                    continue
                proof = writer.absence(cp, key)
                assert reader.absence(cp, key, proof) is True
                assert reader.latest(cp, key, writer.latest(cp, key)) == (False, None)
                valid_absence = key, proof
                counts['detached_gap_absence'] += 1
                row = json.loads(proof.payload)
                for bad in (replace(proof, ordinal=cp.gap_index.rows),
                            replace(proof, slot=True), replace(proof, payload=proof.payload+b' '),
                            replace(proof, payload=raw.canonical(dict(row, next=None if row['next'] else 1))),
                            replace(proof, siblings=proof.siblings+(b'\xff'*32,))):
                    assert reader.absence(cp, key, bad) is None
                    counts['malformed_gap_proof_rejections'] += 1
                # Supply a genuine earlier row under the SAME current gap-log
                # root. The current FIFO ordinal must reject that stale gap.
                earlier = next((j for j in range(proof.ordinal-1, -1, -1)
                                if json.loads(writer.gaps.items[j])['slot'] == proof.slot), None)
                if earlier is not None:
                    stale = replace(proof, ordinal=earlier, payload=writer.gaps.items[earlier],
                                    siblings=tuple(writer.gaps.inclusion(earlier, cp.gap_index.rows)))
                    assert reader.absence(cp, key, stale) is None
                    counts['genuine_obsolete_gap_rejections'] += 1
                if key in previous_absences:
                    old_cp, old_proof = previous_absences[key]
                    unchanged = (old_cp.gap_root, old_cp.gap_index) == (cp.gap_root, cp.gap_index)
                    if unchanged:
                        assert reader.absence(cp, key, old_proof) is True
                        counts['valid_absence_reuse_after_only_repeats'] += 1
                previous_absences[key] = cp, proof
                assert len(proof.siblings) <= 2*cp.gap_index.rows.bit_length()+3
            key, proof = valid_absence
            assert reader.absence(cp, key, proof) is True
            assert reader.absence(replace(cp, raw_root=b'\xff'*32), key, proof) is None
            assert reader.absence(replace(cp, gap_index=replace(cp.gap_index, rows=cp.gap_index.rows+1)),
                                  key, proof) is None
            counts['joint_checkpoint_substitution_rejections'] += 2
    final = checkpoints[0][-1]
    return dict(degree=profile.degree, raw_records=len(records), rows=final.rows, slots=final.slots,
                gap_rows=final.gap_index.rows, original_cuts=len(checkpoints[0]), accounting=accounting)


def failure_checks(counts):
    suite = projected.Suite(raw.example_suite(), fifo.Profile(bits=24, digit_bits=2,
                            pack=8, threshold=32), 2)
    own = raw.encode_record([b'a'], b'own')
    other = raw.encode_record([b'a'], b'different own bytes')
    writers = [projected.Producer(suite, raw.decode_labels) for _ in range(2)]
    roles, packets, checkpoints = [], [], []
    for writer, blob, number in zip(writers, (own, other), (1, suite.config['quorum']-1)):
        writer.append(blob)
        sequence = writer.take_packets()
        packets.append(sequence)
        for _ in range(number):
            role = projected.Auditor(suite, raw.decode_labels)
            role.begin(blob)
            assert all(role.advance(packet) for packet in sequence)
            roles.append(role)
        checkpoints.append(writer.prepare())
    a, b = checkpoints
    assert (a.index, a.gap_index, a.gap_root) == (b.index, b.gap_index, b.gap_root)
    assert a.raw_root != b.raw_root and a.row_root != b.row_root
    assert roles[0].accepts(a) and all(role.accepts(b) for role in roles[1:])
    certification = raw.Certification(suite)
    try:
        certification.attest(a, roles)
    except AssertionError:
        assert not certification.accepted
        counts['same_projection_different_source_cannot_joint_certify'] += 1
    else:
        raise AssertionError('certified disagreeing own source roots')
    auditor = projected.Auditor(suite, raw.decode_labels)
    auditor.begin(own)
    assert auditor.advance(packets[0][0], fail_after_projection=True) is False and auditor.poisoned
    assert not auditor.accepts(a)
    try:
        auditor.checkpoint()
    except AssertionError:
        counts['postcommit_projection_failure_blocks_publication'] += 1
    else:
        raise AssertionError('poisoned projection published')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('Assertions are part of this diagnostic; run without -O.')
    counts = Counter()
    profiles = [exercise(digit, counts) for digit in (1, 3, 4)]
    failure_checks(counts)
    result = dict(status='passed', counts=dict(counts), profiles=profiles,
                  original_source_and_both_indexes_jointly_certified=True,
                  full_row_and_raw_paths_forbidden_for_absence=True,
                  actual_tuple_transcript_memory_remains_charged=True,
                  claims_complete_sota=False, claims_novelty=False, timing_run=False)
    output = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(output)
    print(output, end='')


if __name__ == '__main__':
    main()
