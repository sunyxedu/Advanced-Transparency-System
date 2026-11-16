#!/usr/bin/env python3
"""Own-source receipts, failure boundaries and original-cut public service."""

import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path

import cached_selective_index as index
import cached_selective_source as merkle
import check_selective_raw as raw
import current_row_receipts as mac
import current_value_refresh as copies
import mac_selective_source as source
from check_cached_raw_audit import manager_image
from check_cached_selective_index import image as index_image, semantic
from check_current_row_receipts import image as helper_image
from check_direct_row_queries import forbidden, input_records
from check_refreshed_fifo_raw import general_queries
from demand_snapshot import ReplaySuite


CONTEXT = sha256(b'mac-current-own-source-diagnostic').digest()


def image(a):
    c = a.copies
    return (a.events, a.pending, a.poisoned, semantic(a.index), helper_image(a.helper),
            manager_image(a.raw), manager_image(a.rows), c.pin, manager_image(c.manager),
            c.copy_records, c.copy_joins, c.completed_rounds, a.receipt)


def reject(role, packet, counts, name, **kwargs):
    before = image(role)
    issued = role.helper.work['released_receipts']
    assert not role.advance(packet, **kwargs), name
    assert image(role) == before and role.index.pending is None, name
    assert role.helper.work['released_receipts'] == issued, name
    counts[name] += 1


def blocked(role, counts):
    try:
        role.checkpoint()
    except AssertionError:
        counts['partial_or_poisoned_publication_rejections'] += 1
    else:
        raise AssertionError('published a partial or poisoned source')


def bad_packets(packet):
    receipt, step = packet.refresh, packet.source
    yield replace(packet, refresh=None)
    yield replace(packet, refresh=replace(receipt, slot=True))
    yield replace(packet, refresh=replace(receipt, ordinal=receipt.ordinal+1))
    yield replace(packet, refresh=replace(receipt, digest=b'\xff'*len(receipt.digest)))
    yield replace(packet, refresh=replace(receipt, tag=b'\xff'*32))
    yield replace(packet, source=replace(step, helper=object()))
    after = step.update.after
    yield replace(packet, source=replace(step, update=replace(step.update,
        after=replace(after, root=replace(after.root, root=b'\xff'*len(after.root.root))))))
    if step.old is None:
        yield replace(packet, source=replace(step, old=object()))
    else:
        yield replace(packet, source=replace(step, old=None))
        yield replace(packet, source=replace(step, old=replace(step.old, payload=step.old.payload+b' ')))
        yield replace(packet, source=replace(step, old=replace(step.old,
            receipt=replace(step.old.receipt, ordinal=step.old.receipt.ordinal+1))))


def make_roles(suite):
    roles, providers = [], []
    for i in range(suite.config['quorum']):
        identity, key = sha256(b'role'+bytes((i,))).digest(), sha256(b'finite-key'+bytes((i,))).digest()
        a = source.Auditor(suite, raw.decode_labels, identity, key)
        provider = mac.Provider()
        provider.accept(a.receipt)
        roles.append(a); providers.append(provider)
    return roles, providers


def exercise(b, t, cut, counts):
    original = raw.example_suite()
    p = index.Profile(CONTEXT, b, t, cut)
    suite = source.Suite(original, p, 3)
    writer, reference = source.Producer(suite, raw.decode_labels), merkle.Producer(suite, raw.decode_labels)
    roles, providers = make_roles(suite)
    cert = raw.Certification(suite)
    reader = source.Reader(suite, cert)
    oracle = raw.Replay(ReplaySuite(original, 991), raw.decode_labels)
    saved, old_receipts = [], {}
    labels = {b'not present', b'cold', b'hot'}

    for role in roles:
        release = role.helper.release

        def checked_release(plan, role=role, release=release):
            assert role.index.pin.rows == role.rows.count == role.copies.pin.rows == role.helper.rows
            assert role.events+role.index.pin.slots == role.rows.count
            assert role.stats['accepted_rows'] == role.rows.count-1
            assert role.helper.pending is plan
            counts['receipt_release_after_all_source_state_checks'] += 1
            return release(plan)

        role.helper.release = checked_release

    def publish():
        cp, old_cp = writer.prepare(), reference.prepare()
        assert cp == old_cp and cp.identity() == old_cp.identity()
        assert cp.raw_root == oracle.raw.root and cp.row_root == oracle.rows.root
        cert.attest(cp, roles)
        writer.accept(cp, cert); reference.accept(old_cp, cert)
        saved.append(cp)
        counts['merkle_receipt_public_checkpoint_equalities'] += 1

    publish()
    records = input_records()
    records[13] = raw.encode_record(raw.decode_labels(records[13])+
        [b'mac-fanout/'+bytes((j,)) for j in range(80)], bytes(range(256)))
    for i, blob in enumerate(records):
        labels.update(raw.decode_labels(blob))
        if i == 32:
            hot = raw.key_for(original.config['mapper_id'], b'hot')
            allowed = {writer.locator.locate(k).found.value.slot for k in (raw.MARKER, hot)}
            original_open = writer.helper.open

            def hot_only(slot):
                assert slot in allowed, 'digest refresh fetched a cold row body'
                counts['hot_tail_legitimate_body_reads'] += 1
                return original_open(slot)

            writer.helper.open = hot_only
        writer.append(blob); reference.append(blob)
        packets, expected_packets = writer.take_packets(), reference.take_packets()
        assert len(packets) == len(expected_packets)
        for role in roles:
            role.begin(blob)
        for common, expected in zip(packets, expected_packets):
            assert common.source.update == expected.source.update and common.refresh.old == expected.refresh.old
            packet = source.bind(common, providers[0])
            for bad in bad_packets(packet):
                reject(roles[0], bad, counts, 'malformed_source_receipt_or_index_rejections')
            foreign = source.bind(common, providers[1])
            reject(roles[0], foreign, counts, 'cross_auditor_receipt_rejections')
            old = old_receipts.get(packet.refresh.slot)
            if old is not None and old != packet.refresh:
                reject(roles[0], replace(packet, refresh=old), counts, 'genuine_stale_refresh_rejections')
            old_receipts[packet.refresh.slot] = packet.refresh
            if i < 3 or i % 47 == 0:
                for fault in ('helper_root', 'after_helper'):
                    reject(roles[0], packet, counts, 'precommit_restoration_without_new_receipt', fault=fault)
                reject(roles[0], packet, counts, 'index_prepare_failure_without_new_receipt', index_fault='before_commit')
            for role, provider in zip(roles, providers):
                bound = source.bind(common, provider)
                assert not hasattr(bound.refresh, 'payload')
                assert role.advance(bound) and not role.poisoned
                provider.accept(role.receipt)
                assert role.helper.pending is None and len(provider.receipts) == role.helper.slots
                assert role.helper.work['released_receipts'] == role.rows.count
                counts['accepted_own_source_phases'] += 1
        oracle.append(blob)
        assert writer.current == reference.current == oracle.current
        target = dict(enumerate(oracle.index.last))
        assert index_image(writer.index) == target
        for role in roles:
            assert role.helper.versions == oracle.index.last
            assert role.copies.pin == writer.copies.pin and role.index.pin == writer.index.pin
            assert not {'current', 'locator', 'bindings', 'postings'} & vars(role).keys()
        if i < 32 or (i+1) % 32 == 0:
            publish()
    accounting = [a.helper.accounting() for a in roles]
    writer.detach(); reference.detach()
    # Public clients now receive only the old public archive/certificates.
    # Destroy all current MAC keys, versions and provider receipts first.
    for role in roles:
        role.helper.key = None
        role.helper.versions = role.helper.last_receipt = role.helper.last_plan = None
        role.receipt = None
    for provider in providers:
        provider.receipts = None
    keys = sorted(raw.key_for(original.config['mapper_id'], label) for label in labels)
    general_queries(suite, writer, reader, saved[::8]+saved[-1:], records, keys[::11], counts)
    writer.row_proof = writer.old_head = forbidden
    writer.rows.inclusion = writer.raw.inclusion = forbidden
    reader.row = reader.event = reader.old_head = forbidden
    for cp in saved:
        expected = raw.expanded(records[:cp.raw_count], suite)
        for key in keys:
            values = expected.get(key, [])
            proof = writer.latest(cp, key)
            assert proof == reference.latest(cp, key)
            assert reader.latest(cp, key, proof) == (bool(values), values[-1] if values else None)
            head = reader.head(cp, key, proof.key)
            assert head is not None and head['count'] == len(values)
            assert reader.suffix_absence(cp, key, cp.raw_count, proof) is True
            counts['detached_original_latest_without_private_keys'] += 1
            counts['detached_original_head_and_suffix'] += 2
            counts['detached_original_absence'] += int(not values)
            row, slot = proof.key['row'], proof.key['slot']
            part, _ = copies.selection(suite.copies, cp.copies, slot, row['ordinal'])
            assert 2*part.used <= 2*cp.slots
            for bad in (dict(row, payload=row['payload']+b' '), dict(row, ordinal=cp.rows),
                        dict(row, copy=replace(row['copy'], position=row['copy'].position ^ 1))):
                assert reader.latest(cp, key, replace(proof, key=dict(proof.key, row=bad))) is None
                counts['tampered_public_row_and_copy_rejections'] += 1
            if cp.raw_count >= 96 and key == raw.key_for(original.config['mapper_id'], b'cold'):
                assert cp.rows > row['ordinal']+200 and row['ordinal'] < 2*cp.slots
                counts['old_cold_row_bounded_copy_checks'] += 1
        assert reader.latest(replace(cp, raw_root=b'\xff'*32), key, proof) is None
        counts['uncertified_source_checkpoint_rejections'] += 1
    return dict(b=b, t=t, public_cut=cut, original_cuts=len(saved), rows=saved[-1].rows,
                slots=saved[-1].slots, private_state=accounting)


def fixture():
    suite = source.Suite(raw.example_suite(), index.Profile(CONTEXT, 4, 1, 2), 2)
    writer = source.Producer(suite, raw.decode_labels)
    role = source.Auditor(suite, raw.decode_labels, sha256(b'failure-role').digest())
    provider = mac.Provider(); provider.accept(role.receipt)
    blob = raw.encode_record([b'a'], b'own source')
    writer.append(blob); role.begin(blob)
    return writer, role, source.bind(writer.take_packets()[0], provider)


def failure_boundaries(counts):
    for fault in ('after_index', 'after_copy'):
        writer, role, packet = fixture()
        previous = role.receipt
        assert not role.advance(packet, fault=fault) and role.poisoned
        assert role.helper.work['released_receipts'] == 1 and role.receipt == previous
        assert not role.accepts(writer.prepare()) and not role.advance(packet)
        blocked(role, counts)
        counts['postcommit_faults_release_no_receipt'] += 1
    for name in ('index', 'helper'):
        for install in (False, True):
            writer, role, packet = fixture()
            callee = getattr(role, name)
            original = callee.commit

            def broken(plan, *args, original=original, install=install, **kwargs):
                if install:
                    original(plan, *args, **kwargs)
                raise RuntimeError('unexpected committing callee failure')

            callee.commit = broken
            assert not role.advance(packet) and role.poisoned
            assert role.helper.work['released_receipts'] == 1
            assert not role.accepts(writer.prepare()) and not role.advance(packet)
            blocked(role, counts)
            counts['unexpected_commit_failures_poison_without_receipt'] += 1
    for issue in (False, True):
        writer, role, packet = fixture()
        release, leaked = role.helper.release, []

        def broken_release(plan):
            if issue:
                leaked.append(release(plan))
            raise RuntimeError('receipt delivery boundary failure')

        role.helper.release = broken_release
        assert not role.advance(packet) and role.poisoned
        assert role.helper.rows == role.rows.count == role.index.pin.rows == role.copies.pin.rows == 2
        assert role.helper.work['released_receipts'] == 1+int(issue)
        assert len(leaked) == int(issue)
        if leaked:
            assert role.helper.versions[leaked[0].slot] == leaked[0].ordinal
        assert not role.accepts(writer.prepare()) and not role.advance(packet)
        blocked(role, counts)
        counts['receipt_boundary_failure_never_rewinds_committed_ordinal'] += 1


def different_own_sources(counts):
    suite = source.Suite(raw.example_suite(), index.Profile(CONTEXT, 4, 2, 4), 2)
    writers, groups, checkpoints = [], [], []
    for group, payload in enumerate((b'first own bytes', b'different own bytes')):
        writer = source.Producer(suite, raw.decode_labels)
        roles, providers = [], []
        for i in range(suite.config['quorum']):
            # Independent trusted states must not reuse the same secret key:
            # cloning a state/key and then forking its source is out of model.
            name = bytes((group, i))
            role = source.Auditor(suite, raw.decode_labels, sha256(b'own-role'+name).digest(),
                                  sha256(b'own-key'+name).digest())
            provider = mac.Provider(); provider.accept(role.receipt)
            roles.append(role); providers.append(provider)
        blob = raw.encode_record([b'a', b'b'], payload)
        writer.append(blob)
        packets = writer.take_packets()
        for role in roles:
            role.begin(blob)
        for packet in packets:
            for role, provider in zip(roles, providers):
                assert role.advance(source.bind(packet, provider))
                provider.accept(role.receipt)
        writers.append(writer); groups.append(roles); checkpoints.append(writer.prepare())
    a, b = checkpoints
    assert a.index == b.index and a.raw_root != b.raw_root and a.row_root != b.row_root
    assert a.copies != b.copies and a.identity() != b.identity()
    cert = raw.Certification(suite)
    try:
        cert.attest(a, groups[0][:-1]+groups[1][-1:])
    except AssertionError:
        assert not cert.accepted
        counts['different_own_sources_block_joint_certification'] += 1
    else:
        raise AssertionError('certified contradictory own inputs')
    cert.attest(a, groups[0]); writers[0].accept(a, cert)
    reader = source.Reader(suite, cert)
    key = raw.key_for(suite.config['mapper_id'], b'a')
    proof = writers[0].latest(a, key)
    row = proof.key['row']
    other = writers[1].rows.items[row['ordinal']]
    assert other != row['payload']
    assert reader.latest(a, key, replace(proof, key=dict(proof.key, row=dict(row, payload=other)))) is None
    counts['same_ordinal_other_source_body_rejections'] += 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    assert __debug__, 'Run without -O.'
    counts = Counter()
    profiles = [exercise(b, t, cut, counts) for b, t, cut in ((2, 1, 1), (4, 2, 4))]
    failure_boundaries(counts)
    different_own_sources(counts)
    result = dict(status='passed', counts=dict(sorted(counts.items())), profiles=profiles,
        public_checkpoints_and_queries_equal_merkle_source=True,
        private_mac_state_destroyed_before_historical_queries=True,
        release_after_source_commit_checked=True, mixed_finite_hash_widths=True,
        uniform_pq_instantiation=False, durable_recovery_implemented=False,
        full_wide_source_adapter_executed=False, claims_complete_sota=False,
        claims_novelty=False, timing_run=False)
    output = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(output)
    print(output, end='')


if __name__ == '__main__':
    main()
