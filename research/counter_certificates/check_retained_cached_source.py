#!/usr/bin/env python3
"""Old complete source queries after reclaiming physical wide cached roots."""

import argparse
from collections import Counter
from copy import deepcopy
from dataclasses import replace
import gc
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import weakref

import check_selective_raw as raw
from check_finite_delegation_certificates import assert_public_state, no_private_operations, reject
from check_retained_cached_index import audit, reachable
from check_retained_fifo_source import records
from check_source_checkpoint_certificates import checkpoint_read, checkpoint_wire
from demand_snapshot import ReplaySuite
import finite_delegation_certificates as finite
import retained_cached_index as index
import retained_cached_source as source
import source_checkpoint_certificates as certificates


CONTEXT = sha256(b'retained-wide-cached-source').digest()


def forbidden(*args, **kwargs):
    raise AssertionError('private source/signing state or trusted-ID registry used')


def suite_for(packing):
    profile = index.Profile(CONTEXT, 4, packing, 2 if packing == 1 else 4)
    return source.Suite(raw.example_suite(threshold=2), profile, 2)


def fresh(suite, roster, bundles, counts):
    cert = certificates.PublicCertification(roster, bundles)
    assert cert.checks == 0 and 'accepted' not in vars(cert)
    counts['fresh_public_clients'] += 1
    return source.Reader(suite, cert)


def exercise(packing, counts, fixtures):
    suite = suite_for(packing)
    writer = source.Producer(suite, raw.decode_labels)
    roles = [source.Auditor(suite, raw.decode_labels) for _ in range(4)]
    issuers = [source.OwnSourceIssuer(role, sha256(b'retained-wide-role'+bytes((i,))).digest(), 8)
               for i, role in enumerate(roles)]
    roster = certificates.Roster(suite, [issuer.pin for issuer in issuers])
    for issuer in issuers:
        issuer.bind(roster)
    oracle = raw.Replay(ReplaySuite(suite.original, 733), raw.decode_labels)
    # A genuinely small D_old followed by many new keys in the same row band.
    prefix = 130
    blobs = [raw.encode_record([b'hot'], b'repeated-prefix') for _ in range(prefix)]+records()
    saved, attempt, sparse = [], 0, None
    key = lambda label: raw.key_for(suite.config['mapper_id'], label)

    def publish():
        nonlocal attempt
        cp = writer.prepare()
        assert all(role.checkpoint() == cp for role in roles)
        assert (cp.raw_root, cp.row_root) == (oracle.raw.root, oracle.rows.root)
        attempt += 1
        members = [i for i in range(4) if i != attempt % 4]
        for i, issuer in enumerate(issuers):
            before = issuer.signer.accounting()
            reject(lambda issuer=issuer: issuer.approve(attempt, replace(cp, raw_root=b'\xff'*32)),
                   counts, 'wrong_own_raw_roots_cannot_sign')
            assert issuer.signer.accounting() == before
            if i in members:
                issuer.approve(attempt, cp)
            else:
                issuer.burn(attempt)
        packet = certificates.bundle(roster, cp, attempt, [issuers[i].packet(attempt) for i in members])
        assert roster.verify(cp, packet)
        bad = deepcopy(packet); bad['approvals'][1] = deepcopy(bad['approvals'][0])
        before = dict(writer.anchors), dict(writer.retention.anchors), set(writer.archive.objects.young)
        try:
            writer.accept(cp, certificates.PublicCertification(roster, [bad]))
        except AssertionError:
            counts['invalid_quorum_cannot_retire_roots'] += 1
        else:
            raise AssertionError('invalid quorum accepted')
        assert (dict(writer.anchors), dict(writer.retention.anchors), set(writer.archive.objects.young)) == before
        assert writer.pending == cp
        writer.accept(cp, certificates.PublicCertification(roster, [packet]))
        assert writer.selected(cp) == cp
        expected = raw.expanded(blobs[:cp.raw_count], suite)
        for current in (key(b'hot'), key(b'never-present')):
            values = expected.get(current, [])
            reader = fresh(suite, roster, [packet], counts)
            assert reader.latest(cp, current, writer.latest(cp, current)) == (bool(values), values[-1] if values else None)
            assert reader.certification.checks == 4
            counts['live_queries_without_future_anchor'] += 1
        saved.append((cp, attempt, members, packet))
        counts['independent_own_source_checkpoints'] += len(roles)

    publish()
    for position, blob in enumerate(blobs):
        writer.append(blob)
        packets = writer.take_packets()
        for role in roles:
            role.begin(blob)
            for packet in packets:
                assert role.advance(packet)
                counts['accepted_own_source_phases'] += 1
        oracle.append(blob)
        assert writer.current == oracle.current
        counts['independent_current_source_images'] += 1
        if position == prefix-1:
            publish()
            sparse = saved[-1][0]
        if position >= prefix and (position-prefix < 10 or (position-prefix) % 4 == 3):
            publish()
    assert sparse is not None and sparse.slots == 3
    larger = writer.selected(sparse)
    assert sparse.rows <= larger.rows < 2*sparse.rows and larger.slots > 10*sparse.slots
    assert larger.index.height > sparse.index.height
    counts['small_old_dictionary_larger_anchor_cases'] += 1
    witness = writer.latest(sparse, key(b'hot'))
    assert witness['head']['selected'] == larger
    audit(writer.index, counts)
    # No test-forced collections have been inserted into source updates.
    assert writer.archive.objects.work['forced_collections'] == 0
    issuer_state = [issuer.signer.accounting() for issuer in issuers]
    private_roots = [weakref.ref(n.store.tree) for n in writer.index.nodes
                     if type(n) is index.Leaf and n.store.tree is not None]
    public = [issuer.signer.detach_public() for issuer in issuers]
    for archive in public:
        assert_public_state(archive)
    writer.detach()
    for role in roles:
        vars(role.helper).clear(); vars(role).clear()
    for issuer in issuers:
        issuer.role = issuer.signer = None
        vars(issuer).clear()
    roles = issuers = oracle = None
    gc.collect()
    assert all(ref() is None for ref in private_roots)
    state = writer.retained_accounting()
    assert not state['current_index_present'] and state['historical_header_handles'] == 0
    assert state['objects'] < state['created_objects'] and state['anchor_row_mass'] < 4*writer.rows.count
    arena = writer.archive.objects
    retained = set().union(*(reachable(arena, cp.index) for cp in writer.anchors.values()))
    assert set(arena.young) == retained and len(retained) <= state['anchor_budget']
    metadata = {cp.identity(): (e, members) for cp, e, members, _ in saved}

    def certified(cp):
        e, members = metadata[cp.identity()]
        with no_private_operations():
            packet = certificates.bundle(roster, cp, e, [public[i].packet(e) for i in members])
            assert roster.verify(cp, packet)
        counts['public_only_quorum_regenerations'] += 1
        return packet

    chosen = [key(label) for label in (b'hot', b'cold', b'future-only', b'never-present', b'\0\xff')]
    missing = 0
    for number, (cp, e, members, original) in enumerate(saved):
        selected = writer.selected(cp)
        packet = certified(cp)
        bundles = [packet] if selected == cp else [packet, certified(selected)]
        if cp.index.root.root not in arena.young:
            try:
                writer.key_at(cp, chosen[0])
            except KeyError:
                missing += 1
                counts['retired_original_physical_root_unavailable'] += 1
            else:
                raise AssertionError('missing root still served')
        expected = raw.expanded(blobs[:cp.raw_count], suite)
        for current in chosen:
            values = expected.get(current, [])
            proof = writer.latest(cp, current)
            reader = fresh(suite, roster, bundles, counts)
            assert reader.latest(cp, current, proof) == (bool(values), values[-1] if values else None)
            assert reader.certification.checks == 4+int(selected != cp)
            counts['detached_original_latest'] += 1
            counts['detached_original_absence'] += not values
            assert fresh(suite, roster, bundles, counts).head(cp, current, proof['head'])['count'] == len(values)
            assert fresh(suite, roster, bundles, counts).suffix_absence(cp, current, cp.raw_count, proof)
            counts['detached_heads_and_suffixes'] += 2
            if cp != selected:
                assert fresh(suite, roster, bundles[:1], counts).latest(cp, current, proof) is None
                assert fresh(suite, roster, bundles[1:], counts).latest(cp, current, proof) is None
                counts['both_cut_certificates_required'] += 1
                bad = deepcopy(proof); bad['head']['count'] += 1
                assert fresh(suite, roster, bundles, counts).latest(cp, current, bad) is None
                counts['wrong_old_event_count_rejections'] += 1
                if proof['head']['successor'] is not None:
                    bad = deepcopy(proof); bad['head']['successor'] = None
                    assert fresh(suite, roster, bundles, counts).latest(cp, current, bad) is None
                    counts['missing_first_excluded_event_rejections'] += 1
                bad = deepcopy(proof); bad['head']['extension'] = None
                assert fresh(suite, roster, bundles, counts).latest(cp, current, bad) is None
                counts['missing_raw_prefix_bridge_rejections'] += 1
            for begin, end in sorted({(0, cp.raw_count), (cp.raw_count//3, cp.raw_count), (0, 0)}):
                proof = writer.range(cp, current, begin, end)
                assert fresh(suite, roster, bundles, counts).range(cp, current, begin, end, proof) == [
                    v for v in values if begin <= v['raw_position'] < end]
                counts['detached_complete_raw_time_ranges'] += 1
        if cp.raw_count:
            reader = fresh(suite, roster, [packet], counts)
            assert reader.positional(cp, cp.raw_count-1, writer.positional(cp, cp.raw_count-1)) == blobs[cp.raw_count-1]
            counts['detached_original_positions'] += 1
        if number:
            prior = saved[number-1][0]
            assert fresh(suite, roster, [certified(prior), packet], counts).extension(prior, cp, writer.extension(prior, cp))
            counts['detached_original_extensions'] += 1
        if number in (0, 1, len(saved)-1):
            fixtures.append(dict(packing=packing, pins=list(roster.pins.values()),
                checkpoint=checkpoint_wire(cp), original=original, regenerated=packet))
    assert missing > 0
    return dict(packing=packing, raw_records=len(blobs), rows=writer.rows.count,
        slots=saved[-1][0].slots, source_cuts=len(saved), retired_physical_roots=missing,
        sparse_old=dict(rows=sparse.rows, slots=sparse.slots, height=sparse.index.height),
        sparse_anchor=dict(rows=larger.rows, slots=larger.slots, height=larger.index.height),
        retained=state, signer_state=issuer_state)


def public_only(path):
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
        public_only(args.verify_only)
        return
    assert args.output and args.fixtures
    raw.Certification = forbidden
    counts, fixtures = Counter(), []
    profiles = [exercise(packing, counts, fixtures) for packing in (1, 2)]
    args.fixtures.write_text(json.dumps(fixtures, separators=(',', ':'))+'\n')
    detached = json.loads(subprocess.check_output([sys.executable, __file__, '--verify-only', str(args.fixtures)]))
    result = dict(passed=True, counts=dict(counts), profiles=profiles, detached=detached,
        complete_raw_source_semantics=True, all_original_source_cuts_preserved=True,
        all_original_physical_roots_preserved=False, geometric_reclamation=True,
        real_finite_quorum_certificates=True, mixed_hash_widths=True,
        old_query_bound_uses_row_mass=True, claims_complete_sota=False,
        concrete_pq_security=False, claims_novelty=False, timing_run=False)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True)+'\n')
    print(json.dumps(dict(passed=True, counts=dict(counts), detached=detached)))


if __name__ == '__main__':
    main()
