#!/usr/bin/env python3
"""Own-raw wide routing, bounded copies, cold certificates and full histories."""

import argparse
from collections import Counter
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

import check_cached_selective_index as index_harness
import check_cached_selective_source as source_harness
import check_selective_raw as raw
from check_finite_delegation_certificates import assert_public_state, no_private_operations, reject
from check_retained_fifo_source import records
from check_source_checkpoint_certificates import checkpoint_read, checkpoint_wire, negatives
from check_wide_node_journal import fingerprint
from demand_snapshot import ReplaySuite
import finite_delegation_certificates as finite
import source_checkpoint_certificates as certificates
import wide_cached_index as index
import wide_cached_source as source


CONTEXT = sha256(b'wide-cached-source-composition-v1').digest()


def forbidden(*args, **kwargs):
    raise AssertionError('private constructor or accepted-ID registry used by a public client')


def suite_for(packing, private_cut=0):
    profile = index.Profile(CONTEXT, 4, packing, 2 if packing == 1 else 4)
    return source.Suite(raw.example_suite(), profile, private_cut)


def fresh(suite, roster, bundles, counts):
    cert = certificates.PublicCertification(roster, bundles)
    assert cert.checks == 0 and 'accepted' not in vars(cert)
    counts['fresh_public_clients'] += 1
    return source.Reader(suite, cert)


def exercise(packing, counts, fixtures):
    suites = [suite_for(packing, cut) for cut in (0, 3)]
    assert suites[0].ctx == suites[1].ctx
    writers = [source.Producer(s, raw.decode_labels) for s in suites]
    roles = [source.Auditor(suites[i % 2], raw.decode_labels) for i in range(4)]
    issuers = [source.OwnSourceIssuer(role, sha256(b'wide-cached-role'+bytes((i,))).digest(), 8)
               for i, role in enumerate(roles)]
    suite, writer = suites[0], writers[0]
    roster = certificates.Roster(suite, [issuer.pin for issuer in issuers])
    for issuer in issuers:
        issuer.bind(roster)
    oracle = raw.Replay(ReplaySuite(suite.original, 509), raw.decode_labels)
    blobs, saved, attempts = records(), [], 0
    key = lambda label: raw.key_for(suite.config['mapper_id'], label)

    def publish():
        nonlocal attempts
        pair = [w.prepare() for w in writers]
        cp = pair[0]
        assert pair[0] == pair[1] and all(role.checkpoint() == cp for role in roles)
        assert (cp.raw_root, cp.row_root) == (oracle.raw.root, oracle.rows.root)
        attempts += 1
        members = [i for i in range(4) if i != attempts % 4]
        for i, issuer in enumerate(issuers):
            prior = issuer.signer.accounting()
            reject(lambda issuer=issuer: issuer.approve(attempts, replace(cp, row_root=b'\xff'*32)),
                   counts, 'own_raw_checkpoint_mismatch_rejections')
            assert issuer.signer.accounting() == prior
            if i in members:
                issuer.approve(attempts, cp)
            else:
                issuer.burn(attempts)
                reject(lambda issuer=issuer: issuer.packet(attempts), counts, 'burned_role_rejections')
        packet = certificates.bundle(roster, cp, attempts, [issuers[i].packet(attempts) for i in members])
        assert roster.verify(cp, packet)
        negatives(roster, cp, packet, (saved[-1][0], saved[-1][3]) if saved else None, counts)
        for w in writers:
            w.accept(cp, certificates.PublicCertification(roster, [packet]))
        expected = raw.expanded(blobs[:cp.raw_count], suite)
        for label in (b'hot', b'never-present'):
            values = expected.get(key(label), [])
            proof = writer.latest(cp, key(label))
            reader = fresh(suite, roster, [packet], counts)
            assert reader.latest(cp, key(label), proof) == (bool(values), values[-1] if values else None)
            assert reader.certification.checks == 1
            reader = fresh(suites[1], roster, [packet], counts)
            assert reader.latest(cp, key(label), proof) == (bool(values), values[-1] if values else None)
            counts['cold_live_tip_queries'] += 1
            counts['cross_private_cut_public_proofs'] += 1
        saved.append((cp, attempts, members, packet))
        counts['independent_completed_source_checkpoints'] += len(roles)

    publish()
    for position, blob in enumerate(blobs):
        packets = []
        for w in writers:
            w.append(blob)
            packets.append(w.take_packets())
        for role in roles:
            role.begin(blob)
        assert len(packets[0]) == len(packets[1])
        if position % 11 == 0:
            for issuer in issuers:
                reject(lambda issuer=issuer: issuer.approve(attempts+1, saved[-1][0]),
                       counts, 'incomplete_source_cannot_sign')
        for phase, pair in enumerate(zip(*packets)):
            assert pair[0].source.update == pair[1].source.update
            assert pair[0].refresh.old == pair[1].refresh.old
            if position < 10 or phase == 0:
                for malformed in source_harness.malformed(pair[0]):
                    source_harness.reject(roles[0], malformed, counts, 'source_and_wide_index_rollbacks')
            if phase == 0 and position % 13 == 0:
                for fault in ('helper_root', 'after_helper'):
                    source_harness.reject(roles[0], pair[0], counts, 'coupled_helper_rollbacks', fault=fault)
                source_harness.reject(roles[0], pair[0], counts,
                                      'prepared_wide_index_rollbacks', index_fault='before_commit')
            for i, role in enumerate(roles):
                assert role.advance(pair[i % 2]) and role.index.pending is None
                counts['accepted_own_raw_row_phases'] += 1
        oracle.append(blob)
        assert writers[0].current == writers[1].current == oracle.current
        expected = dict(enumerate(oracle.index.last))
        for w in writers:
            assert index_harness.image(w.index) == expected
            assert w.copies.copy_records == 2*w.rows.count
        for role in roles:
            assert not {'current', 'locator', 'bindings', 'postings'} & vars(role).keys()
            assert role.index.pin == writer.index.pin and role.copies.pin == writer.copies.pin
            assert all(n.store is None for n in role.index.nodes if type(n) is index.Leaf)
            index_harness.geometry(role.index)
            counts['independent_source_images'] += 1
        if position < 10 or position % 4 == 3:
            publish()

    accounting = dict(index=dict(roles[-1].index.work), events=dict(writer.index.events),
        helpers=[role.helper.accounting() for role in roles],
        copies=writer.copies.archive_accounting(), signers=[issuer.signer.accounting() for issuer in issuers])
    # Couple a late failure to actual source signing, then remove private state.
    tail = raw.encode_record([b'unpublished-tail'], b'fail after irreversible index commit')
    writer.append(tail); roles[0].begin(tail)
    first = writer.take_packets()[0]
    assert not roles[0].advance(first, fault='after_index') and roles[0].poisoned
    reject(lambda: issuers[0].approve(attempts+1, saved[-1][0]), counts, 'poisoned_wide_source_cannot_sign')
    archives = [issuer.signer.detach_public() for issuer in issuers]
    for archive in archives:
        assert_public_state(archive)
    for w in writers:
        w.detach()
    for role in roles:
        vars(role.helper).clear(); vars(role).clear()
    for issuer in issuers:
        issuer.role = None; issuer.signer = None; vars(issuer).clear()
    writers[1] = None
    roles = issuers = oracle = None

    chosen = [key(x) for x in (b'hot', b'cold', b'future-only', b'never-present', b'\0\xff')]
    for n, (cp, attempt, members, original) in enumerate(saved):
        with no_private_operations():
            packet = certificates.bundle(roster, cp, attempt, [archives[i].packet(attempt) for i in members])
            assert roster.verify(cp, packet)
        counts['public_only_quorum_regenerations'] += 1
        if n in (0, 3, len(saved)-1):
            fixtures.append(dict(packing=packing, pins=list(roster.pins.values()),
                checkpoint=checkpoint_wire(cp), original=original, regenerated=packet))
        expected = raw.expanded(blobs[:cp.raw_count], suite)
        for current in chosen:
            values = expected.get(current, [])
            for transmitted in (original, packet):
                reader = fresh(suite, roster, [transmitted], counts)
                proof = writer.latest(cp, current)
                assert reader.latest(cp, current, proof) == (bool(values), values[-1] if values else None)
                assert reader.certification.checks == 1
                counts['detached_original_latest'] += 1
                counts['detached_original_absence'] += not values
                assert fresh(suite, roster, [transmitted], counts).head(cp, current, proof.key)['count'] == len(values)
                assert fresh(suite, roster, [transmitted], counts).suffix_absence(cp, current, cp.raw_count, proof)
                counts['detached_original_heads_and_suffixes'] += 2
                bad = replace(proof, key=dict(proof.key, row=dict(proof.key['row'], ordinal=cp.rows)))
                assert reader.latest(cp, current, bad) is None
                counts['wrong_row_ordinal_rejections'] += 1
            for begin, end in sorted({(0, cp.raw_count), (cp.raw_count//3, cp.raw_count), (0, 0)}):
                reader = fresh(suite, roster, [packet], counts)
                proof = writer.range(cp, current, begin, end)
                assert reader.range(cp, current, begin, end, proof) == [
                    v for v in values if begin <= v['raw_position'] < end]
                counts['detached_complete_raw_time_ranges'] += 1
        if cp.raw_count:
            reader = fresh(suite, roster, [packet], counts)
            assert reader.positional(cp, cp.raw_count-1, writer.positional(cp, cp.raw_count-1)) == blobs[cp.raw_count-1]
            counts['detached_original_positions'] += 1
        if n:
            old, _, _, old_packet = saved[n-1]
            reader = fresh(suite, roster, [old_packet, packet], counts)
            assert reader.extension(old, cp, writer.extension(old, cp))
            counts['detached_original_extensions'] += 1
            false = deepcopy(packet); false['checkpoint'] = old.identity().hex()
            assert fresh(suite, roster, [false], counts).latest(old, chosen[0], writer.latest(old, chosen[0])) is None
            counts['genuine_future_certificate_for_old_cut_rejections'] += 1
    return dict(packing=packing, source_cuts=len(saved), rows=saved[-1][0].rows,
                slots=saved[-1][0].slots, raw_records=len(blobs), accounting=accounting)


def verify_public(path):
    raw.Certification = source.Producer = source.Auditor = source.OwnSourceIssuer = forbidden
    finite.Issuer = finite.expand = finite.Delegations = forbidden
    count = 0
    for fixture in json.loads(path.read_text()):
        suite = suite_for(fixture['packing'])
        roster = certificates.Roster(suite, fixture['pins'])
        cp = checkpoint_read(fixture['checkpoint'])
        for name in ('original', 'regenerated'):
            reader = source.Reader(suite, certificates.PublicCertification(roster, [fixture[name]]))
            reader.checkpoint(cp)
            assert reader.certification.checks == 1
            count += 1
    print(json.dumps(dict(passed=True, public_only_certificates=count)))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path)
    parser.add_argument('--fixtures', type=Path)
    parser.add_argument('--verify-only', type=Path)
    args = parser.parse_args()
    if args.verify_only:
        verify_public(args.verify_only)
        return
    assert args.output and args.fixtures
    raw.Certification = forbidden
    old_fingerprint = index_harness.upper_fingerprint
    index_harness.upper_fingerprint = fingerprint
    counts, fixtures = Counter(), []
    try:
        profiles = [exercise(packing, counts, fixtures) for packing in (1, 2)]
    finally:
        index_harness.upper_fingerprint = old_fingerprint
    args.fixtures.write_text(json.dumps(fixtures, separators=(',', ':'))+'\n')
    detached = json.loads(subprocess.check_output([sys.executable, __file__, '--verify-only', str(args.fixtures)]))
    result = dict(passed=True, counts=dict(counts), profiles=profiles, detached=detached,
        wide_cached_copy_source_with_real_certificates=True, full_general_raw_semantics=True,
        all_original_source_cuts=True, geometric_index_reclamation=False,
        mixed_hash_widths=True, timing_run=False, complete_sota_confirmed=False,
        concrete_pq_security=False, claims_novelty=False)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True)+'\n')
    print(json.dumps(dict(passed=True, counts=dict(counts), detached=detached)))


if __name__ == '__main__':
    main()
