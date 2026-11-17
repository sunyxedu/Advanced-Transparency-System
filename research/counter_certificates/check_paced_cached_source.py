"""Cold certified histories across automatic marking and incremental retirement."""

import argparse
from collections import Counter
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path

import check_selective_raw as raw
from check_finite_delegation_certificates import assert_public_state, no_private_operations
from check_paced_cached_index import graph
from demand_snapshot import ReplaySuite
import paced_cached_index as index
import retained_cached_source as source
import source_checkpoint_certificates as certificates


def exercise(counts):
    p = index.Profile(sha256(b'paced-source').digest(), 2, 1, 1)
    original = raw.example_suite(threshold=2)
    suite = source.Suite(original, p, 2, paced_retirement=True)
    ordinary = source.Suite(original, p, 2)
    assert suite.ctx == ordinary.ctx and suite.p.id == ordinary.p.id
    writer = source.Producer(suite, raw.decode_labels)
    plain = source.Producer(ordinary, raw.decode_labels)
    oracle = raw.Replay(ReplaySuite(original, 191), raw.decode_labels)
    roles = [source.Auditor(suite, raw.decode_labels) for _ in range(4)]
    issuers = [source.OwnSourceIssuer(role, sha256(b'paced-role'+bytes([i])).digest(), 8)
               for i, role in enumerate(roles)]
    roster = certificates.Roster(suite, [issuer.pin for issuer in issuers])
    for issuer in issuers:
        issuer.bind(roster)
    blobs, saved, cuts = [], [], {}
    arena, retention = writer.index.objects, writer.retention
    keys = [raw.key_for(suite.config['mapper_id'], label) for label in (b'first', b'second', b'absent')]

    def admit(labels):
        blob = raw.encode_record(labels, b'value'+len(blobs).to_bytes(4,'big'))
        blobs.append(blob)
        writer.append(blob)
        plain.append(blob)
        oracle.append(blob)
        packets = writer.take_packets()
        assert plain.take_packets() == packets
        for role in roles:
            role.begin(blob)
            for packet in packets:
                assert role.advance(packet)
                counts['own_raw_replay_phases'] += 1
        assert writer.current == plain.current == oracle.current
        counts['unchanged_source_transitions'] += 1

    def publish():
        cp = writer.prepare()
        assert cp == plain.prepare() and all(role.checkpoint() == cp for role in roles)
        assert (cp.raw_root,cp.row_root) == (oracle.raw.root,oracle.rows.root)
        attempt = len(saved)+1
        members = tuple(i for i in range(4) if i != attempt % 4)
        for i, issuer in enumerate(issuers):
            if i in members:
                issuer.approve(attempt, cp)
            else:
                issuer.burn(attempt)
        packet = certificates.bundle(roster, cp, attempt, [issuers[i].packet(attempt) for i in members])
        invalid = deepcopy(packet)
        invalid['approvals'][1] = deepcopy(invalid['approvals'][0])
        prior = (arena.epoch,arena.mode,arena.phase_steps,dict(retention.anchors),dict(writer.anchors))
        try:
            writer.accept(cp, certificates.PublicCertification(roster,[invalid]))
        except AssertionError:
            counts['rejected_approvals_preserve_collection'] += 1
        else:
            raise AssertionError('accepted invalid approval')
        assert prior == (arena.epoch,arena.mode,arena.phase_steps,dict(retention.anchors),dict(writer.anchors))
        assert writer.pending == cp
        writer.accept(cp, certificates.PublicCertification(roster,[packet]))
        plain.accept(cp, certificates.PublicCertification(roster,[packet]))
        assert writer.selected(cp) == cp and not retention.last_spent
        expected = raw.expanded(blobs, suite)
        for key in keys:
            values = expected.get(key, [])
            proof = writer.latest(cp, key)
            assert proof == plain.latest(cp, key)
            reader = source.Reader(suite,certificates.PublicCertification(roster,[packet]))
            assert reader.latest(cp,key,proof) == (bool(values),values[-1] if values else None)
            counts['identical_cold_live_proofs'] += 1
        saved.append((cp,attempt,members))
        cuts[cp.identity()] = len(saved)-1
        counts['publications_during_'+arena.mode] += 1

    publish()
    for labels in ([b'first',b'first'],[b'second',b'\0\xff'],[],[b'first',b'second']):
        admit(labels)
        publish()
    seen = set()
    for i in range(3300):
        # A zero-label record has one canonical assignment. It can expose the
        # boundary immediately after a real phase starts and before its first mark.
        admit([b'first'] if i % 37 == 36 else [])
        current = arena.epoch, arena.mode
        if arena.mode != 'idle' and current not in seen:
            seen.add(current)
            publish()
        if retention.work['online_completions'] >= 2:
            break
    assert retention.work['online_completions'] >= 2 and not retention.work['offline_steps']
    assert counts['publications_during_mark'] and counts['publications_during_sweep']
    if saved[-1][0].raw_count != len(blobs):
        publish()
    public = [issuer.signer.detach_public() for issuer in issuers]
    for archive in public:
        assert_public_state(archive)
    writer.detach()
    plain = roles = oracle = issuers = issuer = None
    assert set(arena.young) == graph(arena,[p.index.root.root for p in writer.anchors.values()])
    assert not arena.frozen and not arena.frozen_entries
    old_missing = sum(cp.index.root.root not in arena.young for cp,_,_ in saved)
    assert old_missing > 0

    def certified(cp):
        _, attempt, members = saved[cuts[cp.identity()]]
        with no_private_operations():
            packet = certificates.bundle(roster,cp,attempt,[public[i].packet(attempt) for i in members])
            assert roster.verify(cp,packet)
            return packet

    for at,(cp,_,_) in enumerate(saved):
        selected = writer.selected(cp)
        packets = [certified(cp)]
        if selected != cp:
            packets.append(certified(selected))
        expected = raw.expanded(blobs[:cp.raw_count],suite)
        for key in keys:
            values = expected.get(key,[])
            latest = writer.latest(cp,key)
            reader = source.Reader(suite,certificates.PublicCertification(roster,packets))
            assert reader.latest(cp,key,latest) == (bool(values),values[-1] if values else None)
            counts['detached_latest_or_absence'] += 1
            if selected != cp:
                for one in packets:
                    assert source.Reader(suite,certificates.PublicCertification(roster,[one])).latest(cp,key,latest) is None
                counts['both_certified_roots_required'] += 1
            for begin,end in sorted({(0,cp.raw_count),(cp.raw_count//2,cp.raw_count),(0,0)}):
                proof = writer.range(cp,key,begin,end)
                assert reader.range(cp,key,begin,end,proof) == [v for v in values if begin <= v['raw_position'] < end]
                counts['detached_correctly_bounded_histories'] += 1
        if at:
            prior = saved[at-1][0]
            reader = source.Reader(suite,certificates.PublicCertification(roster,[certified(prior),certified(cp)]))
            assert reader.extension(prior,cp,writer.extension(prior,cp))
            counts['old_checkpoint_extensions'] += 1
    return dict(records=len(blobs),rows=writer.rows.count,cuts=len(saved),missing_old_physical_roots=old_missing,
                retention=dict(retention.work),archive_objects=len(arena.young))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output',required=True,type=Path)
    args = parser.parse_args()
    counts = Counter()
    source_result = exercise(counts)
    result = dict(passed=True,source=source_result,counts=dict(counts),timing_run=False,
                  complete_sota_confirmed=False,finite_mixed_widths=True,public_quorum=True)
    args.output.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(json.dumps(result,sort_keys=True))


if __name__ == '__main__':
    main()
