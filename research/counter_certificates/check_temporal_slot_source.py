#!/usr/bin/env python3
"""Own-source temporal forests, total application absence and old full histories."""

import argparse
from collections import Counter
from copy import deepcopy
from dataclasses import asdict, replace
import gc
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import weakref

import check_selective_raw as raw
from check_finite_delegation_certificates import assert_public_state, no_private_operations
from check_retained_fifo_source import records
import source_checkpoint_certificates as certs
import temporal_slot_forest as forest
import temporal_slot_source as source


def forbidden(*args, **kwargs):
    raise AssertionError('private constructor or accepted-ID trust registry used')


def rejected(call, counts, name, error=ValueError):
    try:
        call()
    except error:
        counts[name] += 1
        return
    raise AssertionError(name)


def fresh(suite, roster, bundles, counts):
    public = certs.PublicCertification(roster, bundles)
    assert public.checks == 0 and 'accepted' not in vars(public)
    counts['fresh_public_clients'] += 1
    return source.Reader(suite, public)


def exercise(base, counts, fixtures):
    suite = source.Suite(raw.example_suite(threshold=2), base)
    writer = source.Producer(suite, raw.decode_labels)
    roles = [source.Auditor(suite, raw.decode_labels) for _ in range(4)]
    issuers = [source.OwnSourceIssuer(role, sha256(b'temporal-source-role'+bytes((i,))).digest(), 8)
               for i, role in enumerate(roles)]
    roster = source.Roster(suite, [issuer.pin for issuer in issuers])
    default = certs.Roster(suite, list(roster.pins.values()))
    for issuer in issuers:
        rejected(lambda issuer=issuer: issuer.bind(default), counts, 'wrong_roster_policy')
        issuer.bind(roster)
    blobs, saved, probes, trace = records(), [], [], []
    attempt, old_gap = 0, None
    key = lambda label: raw.key_for(suite.config['mapper_id'], label)

    def publish():
        nonlocal attempt, old_gap
        cp = writer.prepare()
        literal_last = [None]*cp.slots
        for ordinal, payload in enumerate(writer.rows.items):
            literal_last[json.loads(payload)['slot']] = ordinal
        for role in roles:
            assert role.prepare() == cp
            assert role.current == writer.current
            assert role.index.last == literal_last
            counts['independent_own_source_checkpoints'] += 1
        for slot, ordinal in enumerate(literal_last):
            proof = forest.prove(writer.roots[cp.identity()], slot)
            assert forest.read(suite.temporal, cp.index, slot, proof) == ordinal
            counts['complete_published_slot_oracle_checks'] += 1
        attempt += 1
        participants = [i for i in range(4) if i != attempt % 4]
        for i, issuer in enumerate(issuers):
            rejected(lambda issuer=issuer: issuer.approve(attempt, replace(cp, row_root=b'\xff'*32)),
                     counts, 'own_source_mismatch_rejections')
            if i in participants:
                issuer.approve(attempt, cp)
            else:
                issuer.burn(attempt)
        packet = certs.bundle(roster, cp, attempt, [issuers[i].packet(attempt) for i in participants])
        assert roster.verify(cp, packet) and not default.verify(cp, packet)
        before = dict(writer.anchors), set(writer.roots)
        bad = deepcopy(packet); bad['approvals'].pop()
        rejected(lambda: writer.accept(cp, certs.PublicCertification(roster, [bad])), counts,
                 'invalid_certificate_cannot_retire_forest', AssertionError)
        assert (dict(writer.anchors), set(writer.roots)) == before
        writer.accept(cp, certs.PublicCertification(roster, [packet]))
        for role in roles:
            role.finish(cp)
        assert writer.selected(cp) == cp
        values = raw.expanded(blobs[:cp.raw_count], suite).get(key(b'hot'), [])
        proof = writer.latest(cp, key(b'hot'))
        reader = fresh(suite, roster, [packet], counts)
        assert reader.latest(cp, key(b'hot'), proof) == (bool(values), values[-1] if values else None)
        assert reader.certification.checks == 4
        counts['immediate_cold_tip_queries'] += 1
        proof = writer.latest(cp, key(b'never'))
        reader = fresh(suite, roster, [packet], counts)
        assert reader.latest(cp, key(b'never'), proof) == (False, None)
        kp = proof['head']['key']
        ordinal = forest.read(suite.temporal, cp.index, kp['slot'], kp['index'])
        assert kp['slot'] < cp.slots and ordinal >= 0
        assert writer.row(ordinal)['key'] != key(b'never')
        counts['never_seen_absence_from_logged_predecessor'] += 1
        if cp.raw_count < len(blobs):
            row, gap = writer.key_at(cp, key(b'future-only'))
            assert row['key'] != key(b'future-only')
            old_gap = gap
        else:
            assert old_gap is not None
            slot, ordinal = old_gap['slot'], old_gap['row']['index']
            current_index = forest.prove(writer.roots[cp.identity()], slot)
            now = forest.read(suite.temporal, cp.index, slot, current_index)
            assert now != ordinal and writer.row(now)['next'] == key(b'future-only')
            # Both pieces are genuine under the new cut. The old gap's row
            # ordinal disagrees with the current temporal slot inclusion.
            false_gap = dict(slot=slot, index=current_index, row=writer.row_proof(cp, ordinal))
            rejected(lambda: reader.key(cp, key(b'future-only'), false_gap), counts,
                     'genuine_stale_predecessor_row_rejections', AssertionError)
        saved.append((cp, attempt, participants))
        probes.append(weakref.ref(writer.roots[cp.identity()]))
        gc.collect()
        state = writer.retained_accounting()
        assert state['anchor_row_mass'] < 4*cp.rows
        assert state['map_entries'] <= 5*cp.rows
        trace.append(state)

    publish()
    publish()  # Repeated empty genesis publication has a different physical forest.
    assert saved[0][0].raw_root == saved[1][0].raw_root
    assert saved[0][0].index.root != saved[1][0].index.root
    for position, blob in enumerate(blobs):
        writer.append(blob)
        for role in roles:
            role.append(blob)
            counts['own_raw_record_replays'] += 1
        if position < 10 or position % 4 == 3:
            publish()
        if position == 7:
            publish()  # Repeated nonempty source prefix.
        if position == 20:
            before = dict(writer.anchors), set(writer.roots)
            attempt += 1
            for issuer in issuers:
                issuer.burn(attempt)
                rejected(lambda issuer=issuer: issuer.packet(attempt), counts, 'burned_attempt_rejections')
            assert (dict(writer.anchors), set(writer.roots)) == before
    construction = dict(writer.forest.work)
    assert construction['base_map_entries'] < saved[-1][0].rows
    signer_state = [issuer.signer.accounting() for issuer in issuers]
    replay_state = [dict(current_slots=len(role.current), current_forest_entries=sum(
        run.descriptor.size for run in role.forest.frontier), current_hash_cells=sum(
        len(run.store.manager.archive) for run in role.forest.frontier)) for role in roles]
    archives = [issuer.signer.detach_public() for issuer in issuers]
    for archive in archives:
        assert_public_state(archive)
    writer.detach()
    for role in roles:
        vars(role).clear()
    for issuer in issuers:
        vars(issuer).clear()
    roles = issuers = None
    gc.collect()
    retained = writer.retained_accounting()
    assert retained['current_forest_entries'] == 0
    assert retained['live_maps'] < retained['created_maps']
    assert any(probe() is None for probe in probes)
    counts['collected_original_physical_snapshots'] += sum(probe() is None for probe in probes)
    metadata = {cp.identity(): (e, participants) for cp, e, participants in saved}

    def certified(cp):
        e, participants = metadata[cp.identity()]
        with no_private_operations():
            packet = certs.bundle(roster, cp, e, [archives[i].packet(e) for i in participants])
            assert roster.verify(cp, packet)
        counts['public_archive_quorum_regenerations'] += 1
        return packet

    chosen = [key(label) for label in (b'hot', b'cold', b'never', b'future-only', b'\0\xff')]
    query_work = Counter()
    for n, (cp, e, participants) in enumerate(saved):
        selected = writer.selected(cp)
        packet = certified(cp)
        bundles = [packet] if cp == selected else [packet, certified(selected)]
        if cp.identity() not in writer.roots:
            rejected(lambda: writer.key_at(cp, chosen[0]), counts, 'retired_physical_forest_unavailable', KeyError)
        expected = raw.expanded(blobs[:cp.raw_count], suite)
        for current in chosen:
            values = expected.get(current, [])
            proof = writer.latest(cp, current)
            kp = proof['head']['key']
            forest.read(suite.temporal, selected.index, kp['slot'], kp['index'], query_work)
            reader = fresh(suite, roster, bundles, counts)
            assert reader.latest(cp, current, proof) == (bool(values), values[-1] if values else None)
            counts['detached_original_latest'] += 1
            counts['detached_original_absence'] += not values
            assert reader.certification.checks == 4+int(selected != cp)
            if selected != cp:
                assert fresh(suite, roster, bundles[:1], counts).latest(cp, current, proof) is None
                assert fresh(suite, roster, bundles[1:], counts).latest(cp, current, proof) is None
                counts['original_and_anchor_certificates_required'] += 1
            if proof['head']['successor'] is not None:
                bad = deepcopy(proof); bad['head']['successor'] = None
                assert fresh(suite, roster, bundles, counts).latest(cp, current, bad) is None
                counts['missing_consecutive_event_rejections'] += 1
            for x, y in sorted({(0, cp.raw_count), (cp.raw_count//3, cp.raw_count), (0, 0)}):
                answer = fresh(suite, roster, bundles, counts).range(cp, current, x, y,
                    writer.range(cp, current, x, y))
                assert answer == [v for v in values if x <= v['raw_position'] < y]
                counts['detached_complete_raw_time_ranges'] += 1
            assert fresh(suite, roster, bundles, counts).suffix_absence(cp, current, cp.raw_count, proof) is True
            counts['detached_suffix_absence'] += 1
        if cp.raw_count:
            i = cp.raw_count-1
            assert fresh(suite, roster, [packet], counts).positional(cp, i, writer.positional(cp, i)) == blobs[i]
            counts['detached_positions'] += 1
        if n:
            previous = saved[n-1][0]
            evidence = [certified(previous), packet]
            reader = fresh(suite, roster, evidence, counts)
            assert reader.extension(previous, cp, writer.extension(previous, cp)) is True
            counts['detached_extensions'] += 1
            if previous.raw_count == cp.raw_count:
                assert reader.extension(cp, previous, None) is None
                counts['empty_publication_epoch_order_rejections'] += 1
        if n in (0, len(saved)//2, len(saved)-1):
            fixtures.append(dict(base=base, pins=list(roster.pins.values()), checkpoint=asdict(cp), packet=packet))
    assert counts['missing_consecutive_event_rejections']
    assert writer.forest.work == construction  # Public queries did not enter the construction ledger.
    return dict(base=base, source_cuts=len(saved), attempts=attempt, raw_records=len(blobs),
                rows=saved[-1][0].rows, slots=saved[-1][0].slots, construction=construction,
                replay_state=replay_state, signer_state=signer_state, retention_trace=trace,
                detached_retention=retained, public_query_work=dict(query_work))


def public_only(path):
    source.Producer = source.Auditor = source.OwnSourceIssuer = raw.Certification = forbidden
    cases = json.loads(path.read_text(), object_hook=lambda x:
                       bytes.fromhex(x['octets']) if set(x) == {'octets'} else x)
    with no_private_operations():
        for case in cases:
            suite = source.Suite(raw.example_suite(threshold=2), case['base'])
            roster = source.Roster(suite, case['pins'])
            body = case['checkpoint']; body['index'] = forest.Pin(**body['index'])
            cp = source.Snapshot(**body)
            assert roster.verify(cp, case['packet'])
            assert not certs.Roster(suite, case['pins']).verify(cp, case['packet'])
    return dict(passed=True, public_only_quorums=len(cases))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--fixtures', type=Path)
    parser.add_argument('--verify-only', type=Path)
    args = parser.parse_args()
    assert __debug__, 'Run without -O.'
    if args.verify_only:
        print(json.dumps(public_only(args.verify_only))); return
    assert args.output and args.fixtures
    raw.Certification = forbidden
    counts, fixtures = Counter(), []
    profiles = [exercise(base, counts, fixtures) for base in (2, 4)]
    args.fixtures.write_text(json.dumps(fixtures, default=lambda x: {'octets':x.hex()})+'\n')
    separate = json.loads(subprocess.check_output([sys.executable, __file__, '--verify-only', str(args.fixtures)]))
    result = dict(passed=True, counts=dict(counts), profiles=profiles, separate_process=separate,
                  total_application_absence_from_initialized_temporal_slots=True,
                  actual_quorum_certificates=True, all_original_source_cuts_preserved=True,
                  original_physical_forests_retained=False, small_state_replay=False,
                  exact_bud_protocol=False, timing_run=False, claims_complete_sota=False,
                  claims_novelty=False, concrete_pq_security=False)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True)+'\n')
    print(json.dumps(dict(passed=True, counts=dict(counts), separate_process=separate), sort_keys=True))


if __name__ == '__main__':
    main()
