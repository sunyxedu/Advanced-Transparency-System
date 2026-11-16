#!/usr/bin/env python3
"""Own-source quorum signatures and cold original-cut historical service."""

import argparse
from collections import Counter
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

import approval_journal as journal
import cached_selective_index as index
import cached_selective_source as cached
import check_selective_raw as raw
import current_row_receipts as mac
import current_value_refresh as copies
import dyadic_key_blocks as data
import finite_delegation_certificates as finite
import mac_selective_source as source
import source_checkpoint_certificates as certs
from check_direct_row_queries import input_records
from check_finite_delegation_certificates import assert_public_state, injected, no_private_operations, reject
from demand_snapshot import ReplaySuite


CONTEXT = sha256(b'concrete-source-certificates-diagnostic').digest()


def forbidden(*args, **kwargs):
    raise AssertionError('cold public verification touched private construction or a trust registry')


def checkpoint_wire(cp):
    def convert(value):
        if type(value) is bytes:
            return {'octets': value.hex()}
        if type(value) is dict:
            return {k: convert(v) for k, v in value.items()}
        return value
    return convert(asdict(cp))


def checkpoint_read(body):
    """Only fixed public checkpoint types; test transport, not a production codec."""
    def convert(value):
        if type(value) is dict:
            if set(value) == {'octets'}:
                return bytes.fromhex(value['octets'])
            return {k: convert(v) for k, v in value.items()}
        return value
    body = convert(body)
    pin = body['index']
    pin['root'] = index.radix.Ref(**pin['root'])
    body['index'] = index.Pin(**pin)
    cp = body['copies']
    for name in ('current', 'previous'):
        if cp[name] is not None:
            cp[name] = copies.Round(**cp[name])
    body['copies'] = copies.Snapshot(**cp)
    return cached.Snapshot(**body)


def make_suite(t):
    return source.Suite(raw.example_suite(), index.Profile(CONTEXT, 4, t, 2), 2)


def fresh_reader(suite, roster, bundles, counts):
    certification = certs.PublicCertification(roster, bundles)
    assert 'accepted' not in vars(certification) and certification.checks == 0
    counts['fresh_public_clients'] += 1
    return source.Reader(suite, certification)


def negatives(roster, cp, original, previous, counts):
    candidates = []
    for key, value in [('scheme', 'other'), ('source', 'other'), ('roster', 'ff'*32),
                       ('attempt', True), ('attempt', original['attempt']+1),
                       ('checkpoint', 'ff'*32), ('extra', 1)]:
        packet = deepcopy(original); packet[key] = value; candidates.append(packet)
    packet = deepcopy(original); packet['approvals'].pop(); candidates.append(packet)
    packet = deepcopy(original); packet['approvals'][1] = deepcopy(packet['approvals'][0]); candidates.append(packet)
    packet = deepcopy(original); packet['approvals'][0]['issuer'] = 'unknown'; candidates.append(packet)
    packet = deepcopy(original); packet['approvals'][0]['leaf_signature'][0] = 'ff'*32; candidates.append(packet)
    if previous:
        old_cp, old = previous
        assert roster.verify(old_cp, old)
        packet = deepcopy(original); packet['approvals'][0] = deepcopy(old['approvals'][0]); candidates.append(packet)
        assert not roster.verify(cp, old) and not roster.verify(old_cp, original)
        counts['genuine_cross_cut_bundle_rejections'] += 2
    for packet in candidates:
        assert not roster.verify(cp, packet)
        counts['malformed_or_spliced_quorum_rejections'] += 1
    assert not roster.verify(replace(cp, raw_root=b'\xff'*32), original)
    assert not roster.verify(replace(cp, row_root=b'\xff'*32), original)
    assert not roster.verify(replace(cp, events=cp.events+1), original)
    assert not roster.verify(replace(cp, index=None), original)
    assert not roster.verify(replace(cp, copies=None), original)
    counts['changed_original_checkpoint_rejections'] += 5


def exercise(t, counts, public_fixtures):
    suite = make_suite(t)
    writer = source.Producer(suite, raw.decode_labels)
    roles, providers = [], []
    for n in range(suite.config['auditors']):
        role = source.Auditor(suite, raw.decode_labels, sha256(b'own-source-role'+bytes((n,))).digest())
        provider = mac.Provider(); provider.accept(role.receipt)
        roles.append(role); providers.append(provider)
    issuers = [certs.OwnSourceIssuer(role, 8) for role in roles]
    pins = [issuer.pin for issuer in issuers]
    roster = certs.Roster(suite, pins)
    assert certs.Roster(suite, pins[::-1]).identity == roster.identity
    reject(lambda: certs.Roster(suite, pins[:-1]+[pins[0]]), counts, 'duplicate_roster_rejections')
    for issuer in issuers:
        issuer.bind(roster)
        reject(lambda issuer=issuer: issuer.bind(roster), counts, 'roster_rebinding_rejections')
    oracle = raw.Replay(ReplaySuite(suite.original, 997), raw.decode_labels)
    saved, participants = [], []
    labels = {b'cold', b'hot', b'not present', b'future-only', b'\0\xff'}
    key = lambda label: raw.key_for(suite.config['mapper_id'], label)

    def publish():
        cp = writer.prepare()
        e = len(saved)+1
        assert cp.raw_root == oracle.raw.root and cp.row_root == oracle.rows.root
        altered = replace(cp, raw_root=b'\xff'*32)
        for issuer in issuers:
            before = issuer.signer.accounting()
            reject(lambda issuer=issuer: issuer.approve(e, altered), counts, 'own_source_mismatch_before_signing')
            assert issuer.signer.accounting() == before and not issuer.signer.poisoned
        members = [i for i in range(len(issuers)) if i != e % len(issuers)]
        for i, issuer in enumerate(issuers):
            if i in members:
                issuer.approve(e, cp)
            else:
                issuer.burn(e)
                reject(lambda issuer=issuer: issuer.packet(e), counts, 'burned_role_cannot_supply_approval')
        packet = certs.bundle(roster, cp, e, [issuers[i].packet(e) for i in members])
        assert roster.verify(cp, packet)
        assert all(p['anchor'] == e for p in packet['approvals'])
        negatives(roster, cp, packet, saved[-1] if saved else None, counts)
        certification = certs.PublicCertification(roster, [packet])
        writer.accept(cp, certification)
        assert certification.checks == 1
        expected = raw.expanded(records[:cp.raw_count], suite).get(key(b'hot'), [])
        reader = fresh_reader(suite, roster, [packet], counts)
        assert reader.latest(cp, key(b'hot'), writer.latest(cp, key(b'hot'))) == (
            bool(expected), expected[-1] if expected else None)
        assert reader.certification.checks == 1
        saved.append((cp, packet)); participants.append(members)
        counts['live_tip_cold_quorum_queries'] += 1

    records = input_records()[:80]
    records[13] = raw.encode_record(raw.decode_labels(records[13])+
        [b'wide/'+bytes((n,)) for n in range(43)], bytes(range(256)))
    records[-1] = raw.encode_record([b'future-only', b'hot', b'hot'], b'late raw bytes')
    publish()
    for i, blob in enumerate(records):
        labels.update(raw.decode_labels(blob))
        writer.append(blob)
        for role in roles:
            role.begin(blob)
        if i % 13 == 0:
            for issuer in issuers:
                before = issuer.signer.accounting()
                reject(lambda issuer=issuer: issuer.approve(len(saved)+1, saved[-1][0]),
                       counts, 'partial_source_cannot_sign')
                assert issuer.signer.accounting() == before
        for packet in writer.take_packets():
            for role, provider in zip(roles, providers):
                assert role.advance(source.bind(packet, provider))
                provider.accept(role.receipt)
                counts['own_source_row_phases'] += 1
        oracle.append(blob)
        assert writer.current == oracle.current
        if i < 12 or (i+1) % 8 == 0:
            publish()

    # A source failure cannot create a new approval; a signing failure cannot
    # retry a consumed key. Previously completed public packets survive both.
    tail = raw.encode_record([b'unpublished'], b'not a published checkpoint')
    writer.append(tail); roles[0].begin(tail)
    first = source.bind(writer.take_packets()[0], providers[0])
    assert not roles[0].advance(first, fault='after_copy') and roles[0].poisoned
    before = issuers[0].signer.accounting()
    reject(lambda: issuers[0].approve(len(saved)+1, saved[-1][0]), counts, 'poisoned_source_cannot_sign')
    assert issuers[0].signer.accounting() == before
    before_e = issuers[1].signer.e
    with injected(data, 'expand', True):
        reject(lambda: issuers[1].approve(len(saved)+1, saved[-1][0]),
               counts, 'own_source_signing_failure', RuntimeError)
    assert issuers[1].signer.poisoned and issuers[1].signer.e == before_e
    reject(lambda: issuers[1].approve(len(saved)+1, saved[-1][0]),
           counts, 'own_source_signing_retry_stopped', RuntimeError)

    regenerated = []
    for (cp, original), members in zip(saved, participants):
        packet = certs.bundle(roster, cp, original['attempt'],
                              [issuers[i].packet(original['attempt']) for i in members])
        assert roster.verify(cp, packet) and roster.verify(cp, original)
        regenerated.append(packet)
        counts['regenerated_quorum_certificates'] += 1
        counts['old_quorum_anchor_changes'] += any(a['anchor'] != b['anchor']
            for a, b in zip(packet['approvals'], original['approvals']))
    for offset in (0, 3, len(saved)-1):
        cp, original = saved[offset]
        public_fixtures.append(dict(t=t, pins=deepcopy(pins), checkpoint=checkpoint_wire(cp),
                                    original=original, regenerated=regenerated[offset]))
    private_accounting = [issuer.signer.accounting() for issuer in issuers]
    archives = [issuer.signer.detach_public() for issuer in issuers]
    for archive in archives:
        assert_public_state(archive)
    for issuer in issuers:
        reject(lambda issuer=issuer: issuer.signer.consume(len(saved)+1, b'no resumption'),
               counts, 'detached_source_signer_cannot_resume', RuntimeError)
    writer.detach()
    for role in roles:
        vars(role.helper).clear()
        vars(role).clear()
    for provider in providers:
        provider.receipts = None
    for issuer in issuers:
        issuer.role = None
        for block in issuer.signer.blocks.values():
            block.seeds = None
        issuer.signer.top.seeds = None
        issuer.signer = None
        vars(issuer).clear()
    # Keep only public archives, certificates and independent raw oracle data.
    roles = providers = issuers = oracle = None
    chosen = sorted({key(x) for x in (b'hot', b'cold', b'future-only', b'not present', b'\0\xff')})
    for n, ((cp, original), earlier_regenerated) in enumerate(zip(saved, regenerated)):
        with no_private_operations():
            regenerated_packet = certs.bundle(roster, cp, original['attempt'],
                [archives[i].packet(original['attempt']) for i in participants[n]])
            assert roster.verify(cp, regenerated_packet) and regenerated_packet == earlier_regenerated
        counts['public_archive_source_regenerations_after_private_state_removal'] += 1
        expected = raw.expanded(records[:cp.raw_count], suite)
        for current in chosen:
            values = expected.get(current, [])
            for packet in (original, regenerated_packet):
                reader = fresh_reader(suite, roster, [packet], counts)
                proof = writer.latest(cp, current)
                assert reader.latest(cp, current, proof) == (bool(values), values[-1] if values else None)
                assert reader.certification.checks == 1
                counts['detached_original_latest'] += 1
                counts['detached_original_absence'] += not values
                reader = fresh_reader(suite, roster, [packet], counts)
                head = reader.head(cp, current, proof.key)
                assert head is not None and head['count'] == len(values)
                counts['detached_original_heads'] += 1
                reader = fresh_reader(suite, roster, [packet], counts)
                assert reader.suffix_absence(cp, current, cp.raw_count, proof) is True
                counts['detached_original_suffix_absence'] += 1
            for x, y in sorted({(0, cp.raw_count), (cp.raw_count//3, cp.raw_count), (0, 0)}):
                reader = fresh_reader(suite, roster, [original], counts)
                assert reader.range(cp, current, x, y, writer.range(cp, current, x, y)) == [
                    value for value in values if x <= value['raw_position'] < y]
                counts['detached_original_raw_time_ranges'] += 1
        if cp.raw_count:
            reader = fresh_reader(suite, roster, [original], counts)
            position = cp.raw_count-1
            assert reader.positional(cp, position, writer.positional(cp, position)) == records[position]
            counts['detached_original_positions'] += 1
        if n:
            old, old_packet = saved[n-1]
            reader = fresh_reader(suite, roster, [old_packet, original], counts)
            assert reader.extension(old, cp, writer.extension(old, cp)) is True
            counts['detached_original_extensions'] += 1
            # Repackage the genuine later certificate as if it certified the
            # earlier identity; no registry or current source state can help.
            bad = deepcopy(original); bad['checkpoint'] = old.identity().hex()
            reader = fresh_reader(suite, roster, [bad], counts)
            assert reader.latest(old, chosen[0], writer.latest(old, chosen[0])) is None
            counts['cold_clients_reject_genuine_future_certificates_for_old_cuts'] += 1
    return dict(t=t, original_cuts=len(saved), raw_records=len(records),
                final_rows=saved[-1][0].rows, final_slots=saved[-1][0].slots,
                all_role_signing_accounting_after_failure=private_accounting), (roster, saved[-1])


def public_only(filename):
    raw.Certification = source.Producer = source.Auditor = certs.OwnSourceIssuer = forbidden
    finite.Issuer = finite.Delegations = finite.expand = finite.secrets.token_bytes = forbidden
    data.Block = data.expand = journal.Journal = journal.sign_once = forbidden
    count = 0
    for item in json.loads(filename.read_text()):
        suite = make_suite(item['t'])
        roster = certs.Roster(suite, item['pins'])
        cp = checkpoint_read(item['checkpoint'])
        for name in ('original', 'regenerated'):
            certification = certs.PublicCertification(roster, [item[name]])
            source.Reader(suite, certification).checkpoint(cp)
            assert certification.checks == 1
            assert not roster.verify(replace(cp, raw_root=b'\xff'*32), item[name])
            count += 1
    print(json.dumps(dict(passed=True, public_original_checkpoint_certificates=count,
                         private_state_loaded=False, constructors_and_trust_registry_trapped=True)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixtures-out', type=Path)
    parser.add_argument('--verify-only', type=Path)
    args = parser.parse_args()
    if args.verify_only:
        public_only(args.verify_only)
        return
    raw.Certification = forbidden
    counts, fixtures, profiles, controls = Counter(), [], [], []
    for t in (1, 2):
        profile, control = exercise(t, counts, fixtures)
        profiles.append(profile); controls.append(control)
    roster, (cp, original) = controls[0]
    other_roster, (other_cp, other_packet) = controls[1]
    assert other_roster.verify(other_cp, other_packet)
    bad = deepcopy(original); bad['approvals'][0] = deepcopy(other_packet['approvals'][0])
    assert not roster.verify(cp, bad)
    counts['genuine_other_source_approval_rejections'] += 1
    detached = None
    if args.fixtures_out:
        args.fixtures_out.write_text(json.dumps(fixtures, separators=(',', ':'))+'\n')
        detached = json.loads(subprocess.check_output([sys.executable, __file__, '--verify-only',
                                                      str(args.fixtures_out)]))
    print(json.dumps(dict(passed=True, counts=counts, profiles=profiles, detached=detached,
                         timing_run=False, mixed_hash_widths=True, complete_sota_confirmed=False,
                         full_wide_index_service_instantiated=False, durable_recovery=False,
                         concrete_pq_security_claim=False), indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
