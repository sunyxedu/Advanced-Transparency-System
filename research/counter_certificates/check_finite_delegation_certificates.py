#!/usr/bin/env python3
"""Exact schedule, old certificates, genuine splices, and failure boundaries."""

import argparse
from collections import Counter
from contextlib import contextmanager
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

import approval_journal as journal
import dyadic_key_blocks as data
import finite_delegation_certificates as finite
from check_approval_primitives import fold


def image(issuer):
    return (issuer.e, issuer.poisoned, issuer.preparing,
            deepcopy(issuer.anchors), deepcopy(vars(issuer.journal)),
            deepcopy(vars(issuer.top)),
            {r: deepcopy(vars(block)) for r, block in issuer.blocks.items()})


def reject(call, counts, name, exception=ValueError):
    try:
        call()
    except exception:
        counts[name] += 1
    else:
        raise AssertionError(name)


def rebuilt_root(context, issuer, r, leaves, *, capacity=None):
    nodes = leaves[:]
    for h in range(1, len(nodes).bit_length()):
        if capacity is None:
            nodes = [data.join(context, issuer, r, h, i//2, nodes[i], nodes[i+1])
                     for i in range(0, len(nodes), 2)]
        else:
            nodes = [finite.join(context, issuer, capacity, h, i//2, nodes[i], nodes[i+1])
                     for i in range(0, len(nodes), 2)]
    return nodes[0].hex()


def accounting(issuer, counts):
    e, b = issuer.e, issuer.top.capacity
    a = issuer.accounting()
    delegated = (e+1).bit_length()
    assert a['data_seed_slots'] == 2*e+1
    assert a['unused_data_seeds'] == e+1
    assert a['delegation_seed_slots'] == b and a['unused_delegation_seeds'] == b-delegated
    assert a['delegated_trees'] == issuer.preparing == delegated
    assert a['private_seed_bytes'] == 64*(e+1+b-delegated)
    assert a['journal_hash_cells'] == 2*e-e.bit_count()
    assert a['data_hash_cells'] <= 4*e+2 and a['delegation_hash_cells'] == 2*b-1
    assert a['retained_blocks'] == delegated+1 and a['journal_message_slots'] == e
    assert a['retained_data_anchors'] <= e.bit_length()
    assert a['retained_ots_hash_cells'] <= 3*journal.BITS*(delegated+e.bit_length())
    assert not a['python_ram_measured'] and not a['external_archive_authentication']
    for r, block in issuer.blocks.items():
        if len(block.seeds) == 1 << r:
            assert block.root() == rebuilt_root(issuer.context, issuer.issuer, r, block.levels[0])
            assert issuer.top.message(r+1) == data.block_message(issuer.context, issuer.issuer, r, block.root())
            counts['independent_ready_data_roots'] += 1
    counts['complete_state_accounting_checks'] += 1
    return a


def fixture(issuer, e):
    return dict(pin=deepcopy(issuer.pin), message=issuer.journal.messages[e-1].hex(),
                attempt=e, packet=issuer.packet(e))


def malformed(issuer, e, counts):
    original = issuer.packet(e)
    message = issuer.journal.messages[e-1]
    candidates = []
    for key, value in [('context', 'other'), ('issuer', 'other'), ('attempt', True),
                       ('anchor', True), ('anchor', issuer.maximum+1),
                       ('journal_root', 'ff'*32), ('block_root', 'ff'*32),
                       ('message', 'ff'), ('extra', 1)]:
        packet = deepcopy(original); packet[key] = value; candidates.append(packet)
    for key in ('journal_path', 'block_path'):
        packet = deepcopy(original); packet[key] += ['00'*32]; candidates.append(packet)
        if original[key]:
            packet = deepcopy(original); packet[key].pop(); candidates.append(packet)
    packet = deepcopy(original); packet['leaf_signature'][0] = 'ff'*32; candidates.append(packet)
    packet = deepcopy(original); packet['leaf_public'][0] = ['ff'*32]*2; candidates.append(packet)
    for key, value in [('ordinal', True), ('capacity', 3), ('context', 'other'),
                       ('issuer', 'other'), ('message', '00'), ('extra', 1), ('path', [])]:
        packet = deepcopy(original); packet['delegation'][key] = value; candidates.append(packet)
    packet = deepcopy(original); packet['delegation']['signature'][0] = 'ff'*32; candidates.append(packet)
    for packet in candidates:
        assert not finite.verify(issuer.pin, message, e, packet)
        counts['malformed_packet_rejections'] += 1
    for expected in (True, 0, -1, e+1, 1 << 64):
        assert not finite.verify(issuer.pin, message, expected, original)
        counts['wrong_expected_attempt_rejections'] += 1
    for key, value in [('capacity', 3), ('capacity', issuer.top.capacity*2),
                       ('scheme', 'other'), ('root', 'ff'*32), ('extra', 1)]:
        pin = deepcopy(issuer.pin); pin['top'][key] = value
        assert not finite.verify(pin, message, e, original)
        counts['wrong_pin_rejections'] += 1


def exercise(name, b, end, approved, counts, fixtures):
    issuer = finite.Issuer('finite-diagnostic/'+name, 'role/0', b)
    top = issuer.top
    leaves = [finite.leaf(top.context, top.issuer, b, i,
                         top.records[i]['public'] if seed is None else
                         finite.expand(top.context, top.issuer, b, i, seed)[1])
              for i, seed in enumerate(top.seeds)]
    assert top.pin['root'] == rebuilt_root(top.context, top.issuer, None, leaves, capacity=b)
    assert leaves == top.levels[0]
    counts['independent_delegation_roots'] += 1
    accounting(issuer, counts)
    saved = []
    for e in range(1, end+1):
        message = (b'' if e % 13 == 0 else journal.encoded(['approval', e, 'arbitrary bytes', '\u0000'])) if approved(e) else None
        before = image(issuer)
        for number, bad_message in ((e-1, message), (e+1, message), (True, message), (e, 'wrong type')):
            reject(lambda number=number, bad_message=bad_message: issuer.consume(number, bad_message),
                   counts, 'preflight_rejections')
            assert image(issuer) == before
        issuer.consume(e, message)
        accounting(issuer, counts)
        leaves = [journal.leaf_hash(issuer.context, issuer.issuer, i+1, m)
                  for i, m in enumerate(issuer.journal.messages)]
        assert issuer.journal.subtree(0, e).hex() == fold(leaves).hex()
        counts['independent_approval_journal_roots'] += 1
        if message is None:
            reject(lambda: issuer.packet(e), counts, 'burned_packet_requests')
        elif e <= 4 or e & (e+1) == 0:
            saved.append(fixture(issuer, e))
    for e, message in enumerate(issuer.journal.messages, 1):
        if message is None:
            r = e.bit_length()-1
            if r not in issuer.anchors or issuer.anchors[r]['attempt'] < e:
                continue
            anchor = issuer.anchors[r]['attempt']
            packet = issuer.packet(anchor)
            packet.update(attempt=e, message=b'forged approval'.hex(),
                          journal_path=issuer.journal.proof(e-1, anchor))
            assert not finite.verify(issuer.pin, b'forged approval', e, packet)
            counts['genuine_abort_inclusion_rejections'] += 1
            continue
        packet = issuer.packet(e)
        assert finite.verify(issuer.pin, message, e, packet)
        assert not finite.verify(issuer.pin, message+b'wrong', e, packet)
        counts['regenerated_original_approvals'] += 1
        r = e.bit_length()-1
        other = r+2 if r+2 <= issuer.top.e else 1
        if other != r+1:
            genuine = issuer.top.packet(other)
            assert finite.verify_delegation(issuer.top.pin, issuer.top.message(other), other, genuine)
            packet['delegation'] = genuine
            assert not finite.verify(issuer.pin, message, e, packet)
            counts['genuine_wrong_block_delegation_rejections'] += 1
    for saved_packet in saved:
        e = saved_packet['attempt']
        assert finite.verify(saved_packet['pin'], bytes.fromhex(saved_packet['message']), e, saved_packet['packet'])
        current = fixture(issuer, e)
        counts['saved_original_approvals'] += 1
        counts['saved_anchors_later_changed'] += saved_packet['packet']['anchor'] != current['packet']['anchor']
        if e <= 2 or e == saved[-1]['attempt']:
            fixtures.extend((saved_packet, current))
    good = next((e for e, m in enumerate(issuer.journal.messages, 1) if m is not None), None)
    if good is not None:
        malformed(issuer, good, counts)
        packet = issuer.packet(good)
        packet['leaf_public'].clear(); packet['delegation']['public'].clear()
        assert finite.verify(issuer.pin, issuer.journal.messages[good-1], good, issuer.packet(good))
        counts['caller_mutation_does_not_change_archive'] += 1
    if end == issuer.maximum:
        before = image(issuer)
        reject(lambda: issuer.consume(end+1, b'overflow'), counts, 'exhaustion_before_mutation')
        assert image(issuer) == before and not issuer.poisoned
    result = dict(name=name, capacity=b, maximum=issuer.maximum, accounting=issuer.accounting())
    archive = issuer.detach_public()
    assert_public_state(archive)
    assert all(block.seeds is None for block in issuer.blocks.values()) and issuer.top.seeds is None
    reject(lambda: issuer.consume(end+1, b'resume'), counts, 'handoff_prevents_new_signing', RuntimeError)
    reject(issuer.detach_public, counts, 'duplicate_handoff_rejections')
    with no_private_operations():
        for e, message in enumerate(archive.journal.messages, 1):
            if e > archive.e:
                break
            if message is None:
                reject(lambda e=e: archive.packet(e), counts, 'public_archive_burn_rejections')
                continue
            packet = archive.packet(e)
            assert finite.verify(archive.pin, message, e, packet)
            counts['public_archive_regenerations_after_seed_removal'] += 1
        if good is not None:
            message = archive.journal.messages[good-1]
            archive.journal.messages[good-1] = message+b'changed archive'
            assert not finite.verify(archive.pin, message+b'changed archive', good, archive.packet(good))
            archive.journal.messages[good-1] = message
            assert finite.verify(archive.pin, message, good, archive.packet(good))
            counts['tampered_public_archive_cannot_authorize_approval'] += 1
    return result


def assert_public_state(archive):
    assert set(vars(archive)) == {'context', 'issuer', 'e', 'pin', 'journal', 'anchors', 'blocks', 'delegations'}
    assert set(vars(archive.journal)) == {'context', 'issuer', 'messages', 'levels', 'reads', 'hashes'}
    pending, seen = [archive], set()
    while pending:
        value = pending.pop()
        if id(value) in seen:
            continue
        seen.add(id(value))
        if type(value) in (finite.PublicArchive, journal.Journal):
            pending.append(vars(value))
        elif type(value) is dict:
            assert not {'seeds', 'secret', 'owner', 'signer', 'role'} & set(value)
            pending.extend(value.keys()); pending.extend(value.values())
        elif type(value) in (list, tuple):
            pending.extend(value)
        else:
            assert type(value) in (str, bytes, int, bool, type(None)), type(value)


@contextmanager
def no_private_operations():
    def forbidden(*args, **kwargs):
        raise AssertionError('public prover touched private state or signing')

    targets = [(finite, 'Issuer'), (finite, 'Delegations'), (finite, 'expand'),
               (data, 'Block'), (data, 'expand'), (journal, 'Journal'),
               (journal, 'sign_once'), (finite.secrets, 'token_bytes')]
    originals = [(module, name, getattr(module, name)) for module, name in targets]
    try:
        for module, name, _ in originals:
            setattr(module, name, forbidden)
        yield
    finally:
        for module, name, original in originals:
            setattr(module, name, original)


@contextmanager
def injected(target, name, after, occurrence=1):
    original, calls = getattr(target, name), 0

    def broken(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls != occurrence:
            return original(*args, **kwargs)
        if after:
            original(*args, **kwargs)
        raise RuntimeError('injected finite signer failure')

    setattr(target, name, broken)
    try:
        yield
    finally:
        setattr(target, name, original)


def failures(counts):
    for name in ('expand', 'append', 'signature', 'prepare_first', 'prepare_second', 'delegate'):
        for after in (False, True):
            issuer = finite.Issuer('fail-stop', 'role/0', 4)
            issuer.consume(1, b'first'); issuer.consume(2, b'second')
            saved = [fixture(issuer, e) for e in (1, 2)]
            anchors = deepcopy(issuer.anchors)
            target, method, occurrence = {
                'expand': (data, 'expand', 1),
                'append': (issuer.journal, 'append', 1),
                'signature': (journal, 'sign_once', 1),
                'prepare_first': (issuer.blocks[issuer.preparing], 'append', 1),
                'prepare_second': (issuer.blocks[issuer.preparing], 'append', 2),
                'delegate': (issuer.top, 'consume', 1),
            }[name]
            with injected(target, method, after, occurrence):
                reject(lambda: issuer.consume(3, b'never completed'), counts,
                       'injected_signing_failures', RuntimeError)
            assert issuer.poisoned and issuer.e == 2 and issuer.anchors == anchors
            assert issuer.blocks[1].seeds[1] is None
            reject(lambda: issuer.consume(3, b'retry'), counts, 'poisoned_retries', RuntimeError)
            reject(lambda: issuer.consume(4, b'skip'), counts, 'poisoned_skips', RuntimeError)
            reject(lambda: issuer.packet(3), counts, 'incomplete_packet_requests')
            for saved_packet in saved:
                e, message = saved_packet['attempt'], bytes.fromhex(saved_packet['message'])
                assert finite.verify(issuer.pin, message, e, saved_packet['packet'])
                assert finite.verify(issuer.pin, message, e, issuer.packet(e))
                counts['saved_and_regenerated_approvals_after_fail_stop'] += 2
    for after in (False, True):
        top = finite.Delegations('top-fail-stop', 'role/0', 4)
        top.consume(1, b'first')
        saved = top.packet(1)
        with injected(journal, 'sign_once', after):
            reject(lambda: top.consume(2, b'next'), counts, 'direct_delegation_failures', RuntimeError)
        assert top.e == 1 and top.poisoned and top.seeds[1] is None
        reject(lambda: top.consume(2, b'retry'), counts, 'poisoned_delegation_retries', RuntimeError)
        assert finite.verify_delegation(top.pin, b'first', 1, saved)


def public_only(filename):
    def forbidden(*args, **kwargs):
        raise AssertionError('detached verifier touched construction or secrets')

    finite.Issuer = finite.Delegations = finite.expand = finite.secrets.token_bytes = forbidden
    data.Block = data.expand = journal.Journal = journal.sign_once = forbidden
    fixtures = json.loads(filename.read_text())
    for saved in fixtures:
        pin, e, message, packet = saved['pin'], saved['attempt'], bytes.fromhex(saved['message']), saved['packet']
        assert finite.verify(pin, message, e, packet)
        assert not finite.verify(pin, message+b'wrong', e, packet)
    print(json.dumps(dict(public_packets=len(fixtures), private_state_loaded=False,
                         constructors_and_signing_trapped=True, passed=True)))


@contextmanager
def hash_census():
    counts = Counter()
    originals = [(module, module.sha256) for module in (journal, data, finite)]

    def counted(value):
        counts['hash_calls'] += 1
        counts['hash_input_bytes'] += len(value)
        counts['maximum_hash_input_bytes'] = max(counts['maximum_hash_input_bytes'], len(value))
        return sha256(value)

    try:
        for module, _ in originals:
            module.sha256 = counted
        yield counts
    finally:
        for module, original in originals:
            module.sha256 = original


def work_ledger(counts):
    with hash_census() as setup:
        issuer = finite.Issuer('work-census', 'role/0', 8)
    rows = []
    for e in range(1, 32):
        message = bytes((e,))*32
        with hash_census() as update:
            issuer.consume(e, message)
        packet = issuer.packet(e)
        with hash_census() as checking:
            assert finite.verify(issuer.pin, message, e, packet)
        # Count all hash input bytes, including the two full Lamport public
        # keys. A long key hash is not one constant-cost operation.
        assert checking['maximum_hash_input_bytes'] > 128*journal.BITS
        assert update['hash_calls'] <= 16*journal.BITS+10*e.bit_length()+20
        paths = len(packet['block_path'])+len(packet['journal_path'])+len(packet['delegation']['path'])
        assert checking['hash_calls'] == 2*journal.BITS+paths+6
        rows.append(dict(attempt=e, signing=dict(update), verification=dict(checking),
                         path_hashes=paths, encoded_packet_bytes=len(journal.encoded(packet))))
        counts['hash_work_and_long_input_accounting_checks'] += 1
    return dict(setup=dict(setup), attempts=rows, measured_time=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixtures-out', type=Path)
    parser.add_argument('--verify-only', type=Path)
    args = parser.parse_args()
    if args.verify_only:
        public_only(args.verify_only)
        return
    counts, fixtures = Counter(), []
    for b in (2, 4, 8, 16, 32, 64, 128, 256):
        assert finite.limit(b) == min(2**b-2, 2**64-1)
        assert (finite.limit(b)+1).bit_length() <= b
        if b <= 64:
            assert (finite.limit(b)+2).bit_length() == b+1
        counts['symbolic_capacity_checks'] += 1
    cases = [('minimal', 2, 2, lambda e: True), ('small-exhausted', 4, 14, lambda e: e % 3 != 0),
             ('dense-exhausted', 8, 254, lambda e: True), ('holes', 8, 65, lambda e: e % 4 == 3),
             ('burns', 8, 31, lambda e: False), ('sparse', 16, 129, lambda e: e % 19 == 5 or e == 2),
             ('full-profile', 256, 17, lambda e: e % 2 == 1)]
    profiles = [exercise(name, b, end, approved, counts, fixtures) for name, b, end, approved in cases]
    failures(counts)
    work = work_ledger(counts)
    detached = None
    if args.fixtures_out:
        args.fixtures_out.write_text(json.dumps(fixtures, separators=(',', ':'))+'\n')
        detached = json.loads(subprocess.check_output([sys.executable, __file__, '--verify-only',
                                                      str(args.fixtures_out)]))
    print(json.dumps(dict(passed=True, counts=counts, profiles=profiles, detached=detached, hash_work=work,
                         public_fixture_sha256=sha256(args.fixtures_out.read_bytes()).hexdigest()
                         if args.fixtures_out else None, timing_run=False,
                         standard_composition=True, durable_recovery=False,
                         full_service_instantiated=False, complete_sota_confirmed=False,
                         concrete_pq_security_claim=False), indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
