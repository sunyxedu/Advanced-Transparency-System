#!/usr/bin/env python3
"""Cold source histories after physical FIFO roots and private helpers retire."""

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

import cached_fifo_raw as ordinary
import check_selective_raw as raw
import fifo_buffer_archive as fifo
import retained_fifo_source as retained
import sharded_fifo_raw as source
import source_checkpoint_certificates as certs
from check_finite_delegation_certificates import assert_public_state, no_private_operations
from demand_snapshot import ReplaySuite


def rejected(call, counts, name, error=ValueError):
    try:
        call()
    except error:
        counts[name] += 1
        return
    raise AssertionError(name)


def make_suite(profile):
    return source.Suite(raw.example_suite(threshold=2), profile, 2)


def image_bound(snapshot):
    """Exact sufficient byte envelope from the per-level capacity derivation."""
    p, pin = snapshot.pin.profile, snapshot.pin
    objects = retained.graph([snapshot.root])
    heads = [o for o in objects.values() if type(o) is fifo.Header]
    assert len({(h.lo, h.height) for h in heads}) == len(heads)
    per_level = Counter(h.height for h in heads)
    w, d, B = p.word_bytes, p.digest_bytes, p.degree
    result = pin.slots*(1+2*w+d)
    assert per_level[0] <= pin.slots
    for height in range(1, pin.height+1):
        intervals = (pin.slots+B**height-1)//B**height
        assert per_level[height] <= intervals
        header = 1+5*w+2*(1+d)+d
        directory = 1+2*w+B*(1+d)+d
        chunk = 1+5*w+(1+d)+2*p.pack*w+d
        count = (p.threshold_at(height)+p.pack-2)//p.pack
        result += intervals*(header+directory+count*chunk)
    actual = retained.measure(objects)
    assert actual['body_bytes']+actual['digest_bytes'] <= result
    return result


def records():
    out = []
    for i in range(76):
        labels = [b'hot', b'hot'] if i % 7 else []
        if i < 10:
            labels += [b'early/'+bytes((i,))]
        if i % 3 == 0:
            labels += [b'cold', b'\0\xff', b'']
        if i == 9:
            labels += [b'wide/'+bytes((j,)) for j in range(49)]+[bytes(range(256))]
        if i == 75:
            labels += [b'future-only']
        out.append(raw.encode_record(labels, bytes(range(256))*(1+i % 4)))
    return out


def cold_reader(suite, roster, bundles, counts):
    certification = certs.PublicCertification(roster, bundles)
    assert certification.checks == 0 and 'accepted' not in vars(certification)
    counts['fresh_public_clients'] += 1
    return retained.Reader(suite, certification)


def exercise(profile, counts, fixtures):
    suite = make_suite(profile)
    writer = retained.Producer(suite, raw.decode_labels)
    roles = [source.Auditor(suite, raw.decode_labels) for _ in range(suite.config['auditors'])]
    issuers = [retained.OwnSourceIssuer(role, sha256(b'clamped-source-role'+bytes((i,))).digest(), 8)
               for i, role in enumerate(roles)]
    pins = [issuer.pin for issuer in issuers]
    roster = retained.Roster(suite, pins)
    default = certs.Roster(suite, pins)
    assert default.identity == roster.identity  # The source context binds the application.
    for issuer in issuers:
        rejected(lambda issuer=issuer: issuer.bind(default), counts, 'wrong_application_roster_rejections')
        issuer.bind(roster)
    oracle = raw.Replay(ReplaySuite(suite.original, 997), raw.decode_labels)
    saved, probes, trace = [], [], []
    blobs, attempt = records(), 0
    key = lambda label: raw.key_for(suite.config['mapper_id'], label)

    def publish():
        nonlocal attempt
        cp = writer.prepare()
        assert (cp.raw_root, cp.row_root) == (oracle.raw.root, oracle.rows.root)
        attempt += 1
        members = [i for i in range(len(issuers)) if i != attempt % len(issuers)]
        for i, issuer in enumerate(issuers):
            rejected(lambda issuer=issuer: issuer.approve(attempt, replace(cp, raw_root=b'\xff'*32)),
                     counts, 'own_source_root_rejections')
            if i in members:
                issuer.approve(attempt, cp)
            else:
                issuer.burn(attempt)
        packet = certs.bundle(roster, cp, attempt, [issuers[i].packet(attempt) for i in members])
        assert roster.verify(cp, packet) and not default.verify(cp, packet)
        counts['default_checkpoint_type_rejections'] += 1
        before = dict(writer.anchors), set(writer.roots)
        bad = deepcopy(packet); bad['approvals'][1] = deepcopy(bad['approvals'][0])
        rejected(lambda: writer.accept(cp, certs.PublicCertification(roster, [bad])),
                 counts, 'invalid_quorum_cannot_retire_roots', AssertionError)
        assert (dict(writer.anchors), set(writer.roots)) == before and writer.pending == cp
        writer.accept(cp, certs.PublicCertification(roster, [packet]))
        assert writer.selected(cp) == cp
        expected = raw.expanded(blobs[:cp.raw_count], suite).get(key(b'hot'), [])
        reader = cold_reader(suite, roster, [packet], counts)
        assert reader.latest(cp, key(b'hot'), writer.latest(cp, key(b'hot'))) == (
            bool(expected), expected[-1] if expected else None)
        # The inherited diagnostic performs redundant constant-many checks;
        # every one is real cryptography, not an accepted-ID shortcut.
        assert reader.certification.checks == 4
        counts['live_queries_without_future_anchor'] += 1
        saved.append((cp, attempt, members))
        probes.append(weakref.ref(writer.roots[cp.identity()].root))
        gc.collect()
        stats = writer.retained_accounting()
        assert stats['anchor_row_mass'] < 4*cp.rows
        assert stats['retained_roots'] <= cp.rows.bit_length()
        byte_bound = sum(image_bound(snapshot) for snapshot in writer.roots.values())
        assert stats['body_bytes']+stats['digest_bytes'] <= byte_bound
        stats['separate_image_byte_envelope'] = byte_bound
        trace.append(stats)

    publish()
    for position, blob in enumerate(blobs):
        if position == 20:
            before = dict(writer.anchors), set(writer.roots)
            attempt += 1
            for issuer in issuers:
                issuer.burn(attempt)
                rejected(lambda issuer=issuer: issuer.packet(attempt), counts, 'aborted_attempt_has_no_certificate')
            assert (dict(writer.anchors), set(writer.roots)) == before
        writer.append(blob)
        oracle.append(blob)
        packets = writer.take_packets()
        for role in roles:
            role.begin(blob)
            for packet in packets:
                assert role.advance(packet)
                counts['own_source_phases'] += 1
        if position < 10 or position % 4 == 3:
            publish()
    work = writer.index.accounting()
    assert work['split_receives'] > 0
    signer_state = [issuer.signer.accounting() for issuer in issuers]
    archives = [issuer.signer.detach_public() for issuer in issuers]
    for archive in archives:
        assert_public_state(archive)
    writer.detach()
    for role in roles:
        vars(role.helper).clear()
        vars(role).clear()
    for issuer in issuers:
        vars(issuer).clear()
    roles = issuers = oracle = None
    gc.collect()
    detached = writer.retained_accounting()
    assert detached['mutable_nodes'] == detached['mutable_pending_pairs'] == 0
    assert detached['objects'] < detached['created_objects']
    assert any(probe() is None for probe in probes)
    counts['physically_collected_original_roots'] += sum(probe() is None for probe in probes)
    metadata = {cp.identity(): (e, members) for cp, e, members in saved}

    def certified(cp):
        e, members = metadata[cp.identity()]
        with no_private_operations():
            packet = certs.bundle(roster, cp, e, [archives[i].packet(e) for i in members])
            assert roster.verify(cp, packet)
        counts['public_archive_quorum_regenerations'] += 1
        return packet

    chosen = [key(x) for x in (b'hot', b'cold', b'future-only', b'never', b'\0\xff')]
    for n, (cp, e, members) in enumerate(saved):
        selected = writer.selected(cp)
        packet = certified(cp)
        bundles = [packet] if selected == cp else [packet, certified(selected)]
        if cp.identity() not in writer.roots:
            rejected(lambda: writer.key_at(cp, chosen[0]), counts,
                     'discarded_physical_root_unavailable', KeyError)
        expected = raw.expanded(blobs[:cp.raw_count], suite)
        for current in chosen:
            values = expected.get(current, [])
            proof = writer.latest(cp, current)
            reader = cold_reader(suite, roster, bundles, counts)
            assert reader.latest(cp, current, proof) == (bool(values), values[-1] if values else None)
            assert reader.certification.checks == 4+int(selected != cp)
            counts['detached_original_latest'] += 1
            counts['detached_original_absence'] += not values
            if selected != cp:
                assert cold_reader(suite, roster, bundles[:1], counts).latest(cp, current, proof) is None
                assert cold_reader(suite, roster, bundles[1:], counts).latest(cp, current, proof) is None
                counts['both_original_and_anchor_certificates_required'] += 1
                # A real later head still cannot justify a different old cut
                # count, or omit the first excluded Event.
                bad = deepcopy(proof)
                bad['head']['count'] += 1
                assert cold_reader(suite, roster, bundles, counts).latest(cp, current, bad) is None
                counts['cross_cut_count_rejections'] += 1
                if proof['head']['successor'] is not None:
                    bad = deepcopy(proof); bad['head']['successor'] = None
                    assert cold_reader(suite, roster, bundles, counts).latest(cp, current, bad) is None
                    counts['missing_successor_rejections'] += 1
            for x, y in sorted({(0, cp.raw_count), (cp.raw_count//3, cp.raw_count), (0, 0)}):
                reader = cold_reader(suite, roster, bundles, counts)
                assert reader.range(cp, current, x, y, writer.range(cp, current, x, y)) == [
                    value for value in values if x <= value['raw_position'] < y]
                counts['detached_original_ranges'] += 1
            reader = cold_reader(suite, roster, bundles, counts)
            assert reader.suffix_absence(cp, current, cp.raw_count, proof) is True
            counts['detached_original_suffix_absence'] += 1
        if cp.raw_count:
            reader = cold_reader(suite, roster, [packet], counts)
            i = cp.raw_count-1
            assert reader.positional(cp, i, writer.positional(cp, i)) == blobs[i]
            counts['detached_original_positions'] += 1
        if n:
            earlier = saved[n-1][0]
            reader = cold_reader(suite, roster, [certified(earlier), packet], counts)
            assert reader.extension(earlier, cp, writer.extension(earlier, cp)) is True
            counts['detached_original_extensions'] += 1
        if n in (0, len(saved)//2, len(saved)-1):
            fixtures.append(dict(profile={k:v for k,v in vars(profile).items() if k != '_context'},
                                 pins=pins, checkpoint=asdict(cp), packet=packet))
    assert counts['missing_successor_rejections'] and counts['discarded_physical_root_unavailable']
    return dict(degree=profile.degree, raw_records=len(blobs), source_cuts=len(saved), attempts=attempt,
                final_rows=saved[-1][0].rows, final_slots=saved[-1][0].slots, public_fifo_work=work,
                signer_state=signer_state, retention_trace=trace, detached=detached)


def public_only(path):
    def forbidden(*args, **kwargs):
        raise AssertionError('private signing/source construction or trusted registry used')
    raw.Certification = retained.Producer = source.Auditor = retained.OwnSourceIssuer = forbidden
    cases = json.loads(path.read_text(), object_hook=lambda x:
                       bytes.fromhex(x['octets']) if set(x) == {'octets'} else x)
    with no_private_operations():
        for case in cases:
            suite = make_suite(fifo.Profile(**case['profile']))
            roster = retained.Roster(suite, case['pins'])
            body = case['checkpoint']
            fields = body['index']['profile']
            context = fields.pop('_context')
            body['index']['profile'] = fifo.Profile(**fields)
            assert body['index']['profile'].context == context
            body['index'] = fifo.Pin(**body['index'])
            cp = ordinary.Snapshot(**body)
            assert roster.verify(cp, case['packet'])
            assert not certs.Roster(suite, case['pins']).verify(cp, case['packet'])
    return dict(passed=True, public_only_quorums=len(cases))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--fixtures', type=Path)
    parser.add_argument('--verify-only', type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('Assertions required; run without -O.')
    if args.verify_only:
        print(json.dumps(public_only(args.verify_only))); return
    assert args.output and args.fixtures
    counts, fixtures = Counter(), []
    profiles = [exercise(fifo.Profile(bits=16, digit_bits=d, pack=4,
                                     threshold=32*(1 << d)+1, clamp=1), counts, fixtures) for d in (1, 2)]
    args.fixtures.write_text(json.dumps(fixtures, default=lambda x: {'octets':x.hex()})+'\n')
    separate = json.loads(subprocess.check_output([sys.executable, __file__, '--verify-only', str(args.fixtures)]))
    result = dict(passed=True, counts=dict(counts), profiles=profiles, separate_process=separate,
                  original_source_cuts_preserved=True, all_original_physical_roots_retained=False,
                  lifetime_own_source_quorum_premise=True, concrete_pq_security=False,
                  timing_run=False, claims_complete_sota=False, claims_novelty=False)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True)+'\n')
    print(json.dumps(dict(passed=True, counts=dict(counts), separate_process=separate), sort_keys=True))


if __name__ == '__main__':
    main()
