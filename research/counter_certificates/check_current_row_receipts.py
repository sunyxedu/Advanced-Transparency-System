#!/usr/bin/env python3
"""Check current receipt freshness, domain binding and release boundaries."""

import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from random import Random

from cached_selective_source import SharedProfile
import current_row_receipts as mac


def expect_rejection(operation, counts, name):
    try:
        operation()
    except (AssertionError, mac.InjectedFailure):
        counts[name] += 1
    else:
        raise AssertionError(name)


def image(a):
    return a.rows, a.slots, tuple(a.versions), a.pending, a.last_plan, a.last_receipt


def exercise(width, counts):
    p = SharedProfile(sha256(b'mac-helper-source').digest(), 0, 8, width)
    identity, key = sha256(b'role-one').digest(), sha256(b'diagnostic-key-one').digest()
    a, provider = mac.Auditor(p, identity, key), mac.Provider()
    other_roles = [mac.Auditor(p, sha256(b'role-two').digest(), key),
                   mac.Auditor(p, identity, sha256(b'diagnostic-key-two').digest()),
                   mac.Auditor(SharedProfile(sha256(b'foreign-source').digest(), 0, 8, width), identity, key)]
    rng, current, receipts = Random(1771), [], []
    for ordinal in range(210):
        slot = len(current) if len(current) < 64 and (not current or ordinal % 3 == 0) else rng.randrange(len(current))
        body = bytes(rng.randrange(256) for _ in range(ordinal % 97))
        before, plan = image(a), a.prepare(slot, body)
        assert image(a) == before and 'tag' not in vars(plan)
        expect_rejection(lambda: a.release(plan), counts, 'release_before_commit_rejections')
        expect_rejection(lambda: a.commit(plan, fail_after_root=True), counts, 'restored_commit_faults')
        assert image(a) == before
        a.commit(plan)
        assert a.last_receipt == before[-1] and a.work['released_receipts'] == ordinal
        expect_rejection(lambda: a.prepare(slot, body), counts, 'overlapping_transaction_rejections')
        a.rollback(plan)
        assert image(a) == before
        a.commit(plan)
        receipt = a.release(plan)
        assert a.release(plan) is receipt and a.work['released_receipts'] == ordinal+1
        expect_rejection(lambda: a.rollback(plan), counts, 'rollback_after_release_rejections')
        expect_rejection(lambda: a.commit(plan), counts, 'stale_plan_rejections')
        provider.accept(receipt)
        if slot == len(current):
            current.append((ordinal, body))
        else:
            current[slot] = ordinal, body
        receipts.append(receipt)
        for role in other_roles:
            prepared = role.prepare(slot, body)
            role.commit(prepared)
            role.release(prepared)
            assert role.authenticate(receipt) is None
            counts['cross_role_key_or_source_rejections'] += 1
        for target in {slot, rng.randrange(len(current))}:
            version, payload = current[target]
            opening = provider.opening(target, payload)
            assert a.read(opening) == payload
            assert a.authenticate(opening.receipt) == p.leaf(target, version, payload)
            counts['current_body_and_digest_checks'] += 1
            assert a.read(replace(opening, payload=payload+b'\0')) is None
            counts['changed_body_rejections'] += 1
        for bad in (
            replace(receipt, slot=True), replace(receipt, ordinal=True),
            replace(receipt, profile=b'\xff'*32), replace(receipt, tag=b''),
            replace(receipt, tag=b'\xff'*32), replace(receipt, digest=b''),
            replace(receipt, digest=b'\xff'*width),
            replace(receipt, slot=len(current)), replace(receipt, ordinal=ordinal+1),
        ):
            assert a.authenticate(bad) is None
            counts['malformed_or_modified_receipt_rejections'] += 1
        for old in receipts[::11]:
            if current[old.slot][0] != old.ordinal:
                assert a.authenticate(old) is None
                # Relabeling a genuine old digest with the fresh ordinal is
                # rejected by the MAC after the version check passes.
                assert a.authenticate(replace(old, ordinal=current[old.slot][0])) is None
                counts['genuine_old_receipt_and_relabel_rejections'] += 1
        assert a.versions == [v for v, _ in current]
        assert len(provider.receipts) == len(current)
        assert a.accounting()['trusted_ordinal_words'] == len(current)
        counts['committed_assignments'] += 1
    # Finite ordinal admission must fail before mutation or tag issuance.
    while a.rows < p.limit:
        plan = a.prepare(0, b'finite-boundary')
        a.commit(plan)
        provider.accept(a.release(plan))
    before = image(a)
    expect_rejection(lambda: a.prepare(0, b'exhausted'), counts, 'counter_exhaustion_rejections')
    assert image(a) == before
    return dict(digest_bytes=width, state=a.accounting(), work=dict(a.work))


def premature_issuance_negative_control(counts):
    p = SharedProfile(sha256(b'abort-source').digest(), 0, 8, 32)
    a = mac.Auditor(p, sha256(b'role').digest(), sha256(b'test-key').digest())
    tentative = a.prepare(0, b'aborted-own-source-row')
    # Intentionally BROKEN wrapper: a private signer issues a tag on a
    # tentative plan. The real release() interface rejects this call.
    expect_rejection(lambda: a.release(tentative), counts, 'premature_real_interface_rejections')
    leaked = mac.Receipt(a.context, 0, 0, tentative.leaf, a._tag(0, 0, tentative.leaf))
    different = a.prepare(0, b'committed-different-source-row')
    a.commit(different)
    a.release(different)
    assert tentative.leaf != different.leaf
    assert a.read(mac.Opening(leaked, b'aborted-own-source-row')) == b'aborted-own-source-row'
    counts['unsafe_tentative_issuance_attacks_demonstrated'] += 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('Run without -O; assertions check the relation.')
    counts = Counter()
    profiles = [exercise(width, counts) for width in (32, 64, 1024)]
    premature_issuance_negative_control(counts)
    result = dict(status='passed', counts=dict(counts), profiles=profiles,
        mac='finite HMAC-SHA256 with 32-byte key/tag',
        public_digest_width_does_not_increase_mac_security=True,
        requires_nonrollback_trusted_versions_and_commit_before_release=True,
        claims_novelty=False, claims_complete_sota=False, timing_run=False)
    output = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(output)
    print(output, end='')


if __name__ == '__main__':
    main()
