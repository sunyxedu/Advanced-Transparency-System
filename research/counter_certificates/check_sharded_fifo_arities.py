#!/usr/bin/env python3
"""General FIFO fanout with the same independently audited source semantics."""

import argparse
from collections import Counter
from dataclasses import replace
import json
from pathlib import Path

import check_selective_raw as raw
import fifo_buffer_archive as fifo
import sharded_fifo_raw as current
from check_cached_fifo_raw import source_state
from check_cached_raw_audit import query_all
from check_sharded_fifo_raw import reject
from demand_snapshot import ReplaySuite


def inputs():
    out, labels_seen = [], set()
    for step in range(36+96):
        labels = ([b'hot', b'hot'] if step >= 36 else
                  ([] if step % 7 == 0 else [b'hot', bytes((step,)), b'\xff\0', b'hot']))
        if step == 11:
            labels.extend(b'fanout/'+bytes((i,)) for i in range(13))
        out.append(raw.encode_record(labels, bytes((step % 251,))*(step % 23)))
        labels_seen.update(labels)
    return out, labels_seen


def exercise(digit_bits, counts):
    source = raw.example_suite()
    profile = fifo.Profile(bits=24, digit_bits=digit_bits, pack=8, threshold=(1 << digit_bits)*8)
    cuts = (0, 5)
    suites = [current.Suite(source, profile, cut) for cut in cuts]
    writers = [current.Producer(suite, raw.decode_labels) for suite in suites]
    roles = [[current.Auditor(suite, raw.decode_labels) for _ in range(source.config['quorum'])] for suite in suites]
    certs = [raw.Certification(suite) for suite in suites]
    readers = [current.Reader(suite, cert) for suite, cert in zip(suites, certs)]
    oracle = raw.Replay(ReplaySuite(source, 811), raw.decode_labels)
    independent_fifo = fifo.Tree(profile)
    independent_fifo.append(0)
    checkpoints = [[] for _ in cuts]

    def publish():
        pair = [writer.prepare() for writer in writers]
        assert pair[0] == pair[1]
        for writer, aa, cert, saved, cp in zip(writers, roles, certs, checkpoints, pair):
            cert.attest(cp, aa)
            writer.accept(cp, cert)
            saved.append(cp)
        counts['cut_independent_public_checkpoints'] += 1

    publish()
    blobs, labels_seen = inputs()
    packets_total = 0
    for step, blob in enumerate(blobs):
        old_count = writers[0].rows.count
        packets = []
        for writer, aa in zip(writers, roles):
            writer.append(blob)
            packets.append(writer.take_packets())
            for auditor in aa:
                auditor.begin(blob)
        oracle.append(blob)
        assert len(packets[0]) == len(packets[1])
        for phase, pair in enumerate(zip(*packets)):
            assert pair[0].update == pair[1].update
            row = json.loads(writers[0].rows.items[old_count+phase])
            expected = independent_fifo.append(row['slot']).pin
            for packet, aa in zip(pair, roles):
                if step < 3 or step % 31 == 0:
                    reject(aa[0], replace(packet, update=replace(packet.update,
                        after=replace(packet.update.after, root=b'\xff'*32))), counts, 'false_public_pin_rejections')
                    reject(aa[0], packet, counts, 'wide_joint_commit_rollbacks', fault='after_index')
                for auditor in aa:
                    assert auditor.advance(packet) and auditor.index.pin == expected
                    counts['accepted_general_arity_row_phases'] += 1
            counts['ordinary_writer_pin_comparisons'] += 1
            packets_total += 1
        assert writers[0].rows.items == writers[1].rows.items
        assert source_state(writers[0]) == source_state(writers[1]) == source_state(oracle)
        for writer, aa in zip(writers, roles):
            assert writer.current == oracle.current
            for auditor in aa:
                assert source_state(auditor) == source_state(oracle)
                assert auditor.pending is None and not auditor.poisoned
                assert auditor.helper.slots == auditor.index.pin.slots == len(oracle.current)
                assert tuple(auditor.helper.roots) == tuple(root.digest for root in writer.helper.roots)
                assert not hasattr(auditor.index, 'cache')
                auditor.helper.accounting()
        if step < 36 and step % 3 == 2 or step >= 36 and (step-35) % 24 == 0:
            publish()
    cp = checkpoints[0][-1]
    assert cp.raw_count == len(blobs)
    all_keys = sorted(raw.key_for(source.config['mapper_id'], label) for label in labels_seen)
    selected = all_keys[::max(1, len(all_keys)//6)]
    selected.extend((all_keys[-1], raw.key_for(source.config['mapper_id'], b'never present')))
    keys = sorted(set(selected))
    public_cost = Counter()
    for old_cp in checkpoints[0]:
        assert old_cp.rows <= (old_cp.raw_count+1)*old_cp.slots
        counts['raw_row_mass_bounds'] += 1
        saved = writers[0].roots[old_cp.identity()]
        for slot in range(old_cp.slots):
            proof = fifo.prove_batch(saved, (slot,), public_cost)
            ordinal, = fifo.verify_batch(old_cp.index, (slot,), proof, public_cost)
            row = writers[0].row(ordinal)
            assert row['slot'] == slot
            if row['event'] is not None:
                raw_age = old_cp.raw_count-row['event']['raw_position']
                row_age = old_cp.rows-ordinal
                assert 1 <= row_age <= 2*old_cp.slots*raw_age
                body = writers[0].row_proof(old_cp, ordinal)
                assert readers[0].row(old_cp, body) == row
                assert len(body['siblings']) <= 2*(row_age.bit_length()-1)+3
                assert len(body['siblings']) <= 2*((2*old_cp.slots*raw_age).bit_length()-1)+3
                counts['current_row_age_and_membership_bounds'] += 1
                if row['kind'] == 'repair':
                    counts['later_repair_row_age_checks'] += 1
            counts['full_public_original_slot_reads'] += 1
    accounting = []
    for cut, writer, aa, reader, saved, suite in zip(cuts, writers, roles, readers, checkpoints, suites):
        # The last role has no negative attempts, so its update ledger is pure.
        actual, clean = writer.index.accounting(), aa[-1].index.work
        r, f, j, g = (writer.index.rows, actual.get('flushes', 0),
                      actual.get('child_receives', 0), actual.get('growths', 0))
        assert clean['frames'] == r+j and clean['flushes'] == f
        assert clean['full_old_pairs'] < profile.threshold*f or f == 0
        assert clean['partial_old_pairs'] <= (profile.pack-1)*(r+j)
        assert clean['old_directory_slots'] <= profile.degree*f
        assert clean['growth_directory_slots'] == profile.degree*g
        assert clean['new_directory_slots'] == profile.degree*f
        assert aa[-1].helper.work['hash_calls'] >= r*(2*cut+1)
        accounting.append(dict(cut=cut, public_fifo=actual, auditor_fifo_work=dict(clean),
                               auditor_helper=aa[-1].helper.accounting(), current_provider_helper=writer.helper.accounting()))
        writer.detach()
        query_all(suite, writer, reader, saved, blobs, keys, counts, 'detached')
        counts['clean_general_arity_update_ledgers'] += 1
    return dict(degree=profile.degree, word_bits=profile.bits, pack=profile.pack,
                threshold=profile.threshold, rows=cp.rows, slots=cp.slots,
                raw_records=len(blobs), events=cp.events, row_steps=packets_total,
                original_cuts=len(checkpoints[0]), source_counts_and_roots=(
                    cp.raw_count, cp.events, cp.rows, cp.slots, cp.raw_root.hex(), cp.row_root.hex()),
                public_index_query_work=dict(public_cost), accounting=accounting)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('Assertions are part of this diagnostic; run without -O.')
    counts = Counter()
    profiles = [exercise(digit, counts) for digit in (1, 2, 3, 4)]
    assert all(p['source_counts_and_roots'] == profiles[0]['source_counts_and_roots'] for p in profiles)
    result = dict(status='passed', counts=dict(counts), profiles=profiles,
                  source_roots_agree_across_degrees=True, public_pins_agree_across_private_cuts=True,
                  full_fifo_public_proof_cost_is_counted=True, private_helper_not_exported=True,
                  tuple_fifo_packets_retained_in_diagnostic=True,
                  claims_complete_sota=False, claims_novelty=False, timing_run=False)
    output = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(output)
    print(output, end='')


if __name__ == '__main__':
    main()
