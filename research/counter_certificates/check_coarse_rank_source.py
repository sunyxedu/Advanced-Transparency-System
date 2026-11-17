"""Verify complete historical answers using only public original-cut evidence."""

import argparse
from collections import Counter
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json

from check_finite_delegation_certificates import assert_public_state, no_private_operations
from check_retained_fifo_source import records
import check_selective_raw as raw
import coarse_rank_source as source
import source_checkpoint_certificates as certs


def rejects(call):
    try:
        call()
    except (ValueError, AssertionError):
        return
    raise AssertionError('accepted invalid source transition')


def check(summaries=False, suite_factory=None):
    original = raw.example_suite()
    make_suite = suite_factory or (source.SummarySuite if summaries else source.Suite)
    suite = make_suite(original)
    writer = source.Producer(suite, raw.decode_labels)
    roles = [source.Auditor(suite, raw.decode_labels) for _ in range(4)]
    issuers = [source.OwnSourceIssuer(role, sha256(b'coarse-rank-role'+bytes([i])).digest(), 8)
               for i, role in enumerate(roles)]
    roster = source.Roster(suite, [issuer.pin for issuer in issuers])
    for issuer in issuers:
        issuer.bind(roster)
    blobs, saved, counts = records(), [], Counter()

    def publish():
        cp = writer.prepare()
        for role in roles:
            assert role.prepare() == cp and role.current == writer.current
            counts['independent_cuts'] += 1
        e = len(saved)+1
        members = [i for i in range(4) if i != e % 4]
        bad_cp = replace(cp, index=replace(cp.index, root=bytes(32)))
        for i, issuer in enumerate(issuers):
            rejects(lambda: issuer.approve(e, bad_cp))
            if i in members:
                issuer.approve(e, cp)
            else:
                issuer.burn(e)
        bundle = certs.bundle(roster, cp, e, [issuers[i].packet(e) for i in members])
        incomplete = deepcopy(bundle)
        incomplete['approvals'].pop()
        rejects(lambda: writer.accept(cp, certs.PublicCertification(roster, [incomplete])))
        assert writer.pending == cp
        writer.accept(cp, certs.PublicCertification(roster, [bundle]))
        for role in roles:
            role.finish(cp)
        saved.append((cp, members))

    publish()
    publish()
    for i, blob in enumerate(blobs):
        writer.append(blob)
        for role in roles:
            role.append(blob)
            counts['independent_raw_replays'] += 1
        if i in (0, 1, 7, 9, 15, 31, 54, 74, 75):
            publish()
    latest_index = writer.index.pin()
    archives = [issuer.signer.detach_public() for issuer in issuers]
    for role in roles:
        assert role.index.manager.archive is None
        if summaries:
            assert role.index.summaries.retain is False
            assert all(local.blocks is None and local.anchors is None
                       for level in role.index.summaries.levels for local in level)
        vars(role).clear()
    for archive in archives:
        assert_public_state(archive)
    for issuer in issuers:
        vars(issuer).clear()
    writer.detach()
    chosen = [raw.key_for(suite.config['mapper_id'], label) for label in
              (b'never', b'hot', b'future-only', b'', b'\0\xff')]
    packets = []
    with no_private_operations():
        for cp, members in saved:
            e = cp.sequence
            packet = certs.bundle(roster, cp, e, [archives[i].packet(e) for i in members])
            assert roster.verify(cp, packet)
            packets.append(packet)
    for i, (cp, _) in enumerate(saved):
        def reader():
            return source.Reader(suite, certs.PublicCertification(roster, [packets[i]]))
        oracle = raw.expanded(blobs[:cp.raw_count], suite)
        for key in chosen:
            values = oracle.get(key, [])
            latest = writer.latest(cp, key)
            assert latest['head']['selected'] == cp and latest['head']['extension'] is None
            assert reader().latest(cp, key, latest) == (bool(values), values[-1] if values else None)
            counts['original_latest'] += 1
            counts['original_absence'] += not values
            unavailable = source.Reader(suite, certs.PublicCertification(roster, []))
            assert unavailable.latest(cp, key, latest) is None
            if summaries and not counts['wrong_rank_domain']:
                other = source.Reader(source.Suite(original), certs.PublicCertification(roster, [packets[i]]))
                assert other.latest(cp, key, latest) is None
                counts['wrong_rank_domain'] += 1
            for lo, hi in sorted({(0,0), (0,cp.raw_count), (cp.raw_count//3, cp.raw_count)}):
                transcript = writer.range(cp, key, lo, hi)
                got = reader().range(cp, key, lo, hi, transcript)
                assert got == [v for v in values if lo <= v['raw_position'] < hi]
                counts['original_complete_ranges'] += 1
                if got and counts['missing_record'] < 10:
                    transcript['records'].pop()
                    assert reader().range(cp, key, lo, hi, transcript) is None
                    counts['missing_record'] += 1
            cut = cp.raw_count//2
            assert reader().suffix_absence(cp, key, cut, latest) == all(v['raw_position'] < cut for v in values)
            counts['original_suffix_queries'] += 1
        if cp.raw_count:
            at = cp.raw_count-1
            assert reader().positional(cp, at, writer.positional(cp, at)) == blobs[at]
            counts['original_positional'] += 1
        if i:
            previous = saved[i-1][0]
            client = source.Reader(suite, certs.PublicCertification(roster, packets[i-1:i+1]))
            proof = writer.extension(previous, cp)
            assert client.extension(previous, cp, proof) is True
            counts['original_extensions'] += 1
            if previous.raw_count == cp.raw_count:
                assert client.extension(cp, previous, None) is None
                counts['reversed_equal_raw_cuts'] += 1
            else:
                assert client.extension(previous, cp, dict(proof, tape=[])) is None
                counts['wrong_tape_consistency'] += 1
        if i == len(saved)-1:
            before = saved[-2][0]
            key = chosen[2]
            gap, old_proof = writer.key_at(before, key)
            assert gap['key'] != key
            index = writer.index.prove(cp.index, gap['slot'])
            stale = dict(slot=gap['slot'], index=suite.present_slot(cp.index, gap['slot'], index),
                         row=writer.row_proof(cp, old_proof['row']['index']))
            rejects(lambda: reader().key(cp, key, stale))
            counts['genuine_stale_gap'] += 1
    failed = source.Producer(suite, raw.decode_labels)
    try:
        failed.append(blobs[0], fault='after_predecessor_row')
    except raw.InjectedFailure:
        assert failed.poisoned and not failed.accepted
    else:
        raise AssertionError('fault injection did not run')
    rejects(failed.prepare)
    assert counts['missing_record'] and counts['genuine_stale_gap'] and counts['reversed_equal_raw_cuts']
    return dict(raw_records=len(blobs), rows=latest_index.rows, slots=latest_index.slots,
                tape_items=latest_index.items, cuts=len(saved), counts=dict(counts), quorum='3/4',
                full_source=True, original_only=True, timing_run=False, complete_sota_confirmed=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--summaries', action='store_true')
    print(json.dumps(check(parser.parse_args().summaries), indent=2))
