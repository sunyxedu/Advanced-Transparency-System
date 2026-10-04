#!/usr/bin/env python3
"""Detached temporal-manifest proofs, packed helpers and own-byte replay.

Actual SHA-256 hashes and encoded proofs are checked, but this remains a Python
relation diagnostic with fixture seeds, a diagnostic raw mapper and no signing
policy or native performance evidence. Raw and expanded-Event counts differ.
"""
import argparse
from collections import Counter
import hashlib
import itertools
import json
from pathlib import Path
import random

import temporal_manifest_wire as w
from temporal_manifest_model import Archive, Auditor, Chronicle, Manifest, Table, CyclicTable, path
from check_temporal_prefix_suffix import cover as reference_cover


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]


def raw_record(profile, keys, payload=b''):
    keys = sorted(set(keys))
    width = (profile[0]+7)//8
    return (len(keys).to_bytes(2, 'big')+b''.join(key.to_bytes(width, 'big') for key in keys)
            +len(payload).to_bytes(4, 'big')+payload)


def changed_hash(value):
    return ('1' if value[0] == '0' else '0')+value[1:]


def build(profile, records, cases):
    producer, auditor, packets = Archive(profile), Auditor(profile), []
    for raw in records:
        owned = bytearray(raw)
        packet, cp = producer.append(owned)
        owned[:] = b'\xff'*len(owned)
        assert producer.raw_records[-1] == raw
        assert auditor.append(bytes(bytearray(raw)), packet, cp) == cp
        packets.append(packet)
        cases['independent_raw_replays'] += 1
        cases['owned_input_copy_checks'] += 1
    length, radix = len(producer.events), 1 << profile[1]
    expected_tables, expected_rows, child = 0, 0, 1
    while child <= length:
        full, remainder = divmod(length, radix*child)
        partial = remainder//child
        expected_tables += full*(2*radix-1)+partial
        expected_rows += child*(full*radix*radix+partial*(partial+1)//2)
        child *= radix
    assert producer.table_count == auditor.accepted_tables == expected_tables <= 3*length
    assert auditor.row_visits == expected_rows <= producer.row_visits
    assert len(auditor.keys) == length
    assert not hasattr(auditor, 'events') and not hasattr(auditor, 'tables') and not hasattr(auditor, 'manifests')
    assert len(auditor.source.slots) <= length.bit_length()
    assert len(auditor.raw.slots) <= len(records).bit_length()
    helper_bits = 0
    for manifest in producer.manifests[1:]:
        for table in manifest.tables:
            mass, distinct = table.end-table.begin, table.distinct
            fields = table.bit_fields()
            assert fields['representatives'] <= 4*mass+1
            assert fields['inverse'] <= 3*distinct
            assert fields['public_cells'] < 16*distinct
            assert fields['private_occupancy_rank_payload'] < 8*distinct
            helper_bits += fields['representatives']+fields['inverse']+fields['private_occupancy_rank_payload']
            assert not any(name in vars(table) for name in ('keys', 'positions', 'permutation', 'first', 'owners'))
            for key in {event[1] for event in producer.events[table.begin:table.end]}:
                vertex, occupied = table.slot(key)
                assert occupied
                position, calls = table.owner(vertex, lambda p: producer.events[p][1])
                assert table.begin <= position < table.end and producer.events[position][1] == key
                assert calls <= distinct.bit_length()
                assert w.checked_slot(profile, table.descriptor, key, table.open(key)) == (vertex, True)
                cases['encoded_inverse_and_slot_checks'] += 1
    cases['archive_cost_checks'] += 1
    return producer, packets, dict(raw_records=len(records), events=length,
                                   tables=expected_tables, accepted_row_mass=expected_rows,
                                   producer_trial_row_visits=producer.row_visits, trials=producer.trials,
                                   encoded_helper_field_bits=helper_bits)


def check_query(archive, raw_count, key, cases, mutate=False):
    profile, cp = archive.profile, archive.checkpoints[raw_count]
    expected = next((event for event in reversed(archive.events[:cp[1]]) if event[1] == key), None)
    proof = archive.latest(raw_count, key)
    assert w.verify_latest(profile, cp, key, proof) == (True, expected)
    history = archive.history(raw_count, key)
    assert w.verify_history(profile, cp, key, proof, history)
    source_positions = [(p, i) for p, raw in enumerate(archive.raw_records[:raw_count])
                        for i, actual in enumerate(w.project(profile, raw)[0]) if actual == key]
    assert len(history) == len(source_positions)
    assert [record[1] for record in history] == [p for p, _ in source_positions]
    cases['latest_queries'] += 1
    cases['history_queries'] += 1
    decoded = json.loads(proof)
    for piece in decoded[2]:
        cases['piece_'+('leaf' if piece[0] == 'leaf' else ('free' if piece[2][0] == 0 else 'collision'))] += 1
    if not mutate:
        return proof
    bad_proofs = []

    def change(edit):
        value = json.loads(proof)
        edit(value)
        bad_proofs.append(w.encode(value))

    change(lambda value: value.__setitem__(0, True))
    change(lambda value: value.append(None))
    change(lambda value: value[2].append(['leaf', []]))
    if decoded[2]:
        change(lambda value: value[2].pop())
    if expected is not None:
        change(lambda value: value[1][0].__setitem__(0, cp[1]))
        change(lambda value: value[1][0].__setitem__(5, cp[0]))
        change(lambda value: value[1][0].__setitem__(3, True))
        change(lambda value: value.__setitem__(3, value[3]+'00'))
    for i, piece in enumerate(decoded[2]):
        if piece[0] == 'leaf':
            change(lambda value, i=i: value[2][i][1][0].__setitem__(1, key))
            continue
        change(lambda value, i=i: value[2][i][1][1][1].__setitem__(0, value[2][i][1][1][1][0]+1))
        change(lambda value, i=i: value[2][i][1][0][0].__setitem__(0, cp[1]))
        change(lambda value, i=i: value[2][i][1][1][0].__setitem__(2, 'Q' if value[2][i][1][1][0][2] == 'P' else 'P'))
        change(lambda value, i=i: value[2][i][2][1][0].__setitem__(1, changed_hash(value[2][i][2][1][0][1])))
        if piece[2][0] == 1:
            change(lambda value, i=i: value[2][i][2][2][0].__setitem__(0, cp[1]))
            change(lambda value, i=i: value[2][i][2][2][0].__setitem__(1, key))
    bad_proofs.extend([proof+b' ', proof[:-1], b'null', b'[]', b'\xff'])
    for bad in bad_proofs:
        assert not w.verify_latest(profile, cp, key, bad)[0]
    cases['rejected_query_mutations'] += len(bad_proofs)
    other = profile[:]
    other[2] = changed_hash(other[2])
    assert not w.verify_latest(other, cp, key, proof)[0]
    cases['rejected_context_replays'] += 1
    if history:
        mutations = [history[:-1], history+history[-1:]]
        altered = [record[:] for record in history]
        altered[0][2] += '00'
        mutations.append(altered)
        altered = [record[:] for record in history]
        altered[0][1] = cp[0]
        mutations.append(altered)
        if len(history) > 1:
            mutations.append(list(reversed(history)))
        for bad in mutations:
            assert not w.verify_history(profile, cp, key, proof, bad)
        cases['rejected_history_mutations'] += len(mutations)
    return proof


def sources_and_extensions(archive, cuts, cases):
    profile = archive.profile
    for count in cuts:
        cp = archive.checkpoints[count]
        for position in sorted({0, count//2, count-1}) if count else []:
            raw = archive.raw_records[position]
            proof = archive.raw.inclusion(count, position)
            assert w.verify_raw_source(profile, cp, position, raw, proof)
            assert not w.verify_raw_source(profile, cp, position, raw+b'\0', proof)
            assert not w.verify_raw_source(profile, cp, count, raw, proof)
            cases['raw_source_openings'] += 1
        for old_count in (old for old in cuts if old <= count):
            old = archive.checkpoints[old_count]
            proof = archive.extension(old_count, count)
            assert w.verify_extension(profile, old, cp, proof)
            cases['paired_extensions'] += 1
            for column in (1, 2):
                value = json.loads(proof)
                if value[column]:
                    value[column][0] = changed_hash(value[column][0])
                else:
                    value[column].append('0'*64)
                assert not w.verify_extension(profile, old, cp, w.encode(value))
                cases['rejected_extension_mutations'] += 1


def cover_checks(cases):
    rng = random.Random(0xC0AE)
    for a in range(1,7):
        profile = [128, a, 'a1'*32]
        for end in range(257):
            for begin in sorted({0, end, max(0, end-1), end//2, *[rng.randrange(end+1) for _ in range(8)]}):
                assert w.cover(profile, begin, end) == [list(ref) for ref in reference_cover(1 << a, end, begin, end)]
                cases['independent_cover_encodings'] += 1


def exhaustive(cases):
    options = ((), (0,), (1,), (0,1), (1,2), (2,3))
    profile = [2, 1, 'a1'*32]
    for sequence in itertools.product(options, repeat=3):
        records = [raw_record(profile, keys, bytes([i])) for i, keys in enumerate(sequence)]
        archive, _, _ = build(profile, records, cases)
        for count in range(len(records)+1):
            for key in range(4):
                check_query(archive, count, key, cases, count == len(records) and key == 0)
            cases['original_checkpoints'] += 1
        sources_and_extensions(archive, list(range(len(records)+1)), cases)
        cases['exhaustive_streams'] += 1


def patterns(cases):
    rng = random.Random(0xA17E2026)
    result = []
    for width, a, length in ((8,1,65), (8,2,129), (16,3,131), (128,3,257)):
        profile, universe = [width,a,'a1'*32], 1 << width
        sequences = dict(hot=[(1,)]*length,
                         random=[(rng.randrange(universe),) for _ in range(length)],
                         multiple=[tuple(sorted({rng.randrange(universe) for _ in range(1+i%3)})) for i in range(length)],
                         empty_interleaved=[() if i % 3 else (0,1) for i in range(length)])
        for name, key_rows in sequences.items():
            records = [raw_record(profile, keys, bytes([i % 256])*(i % 13)) for i, keys in enumerate(key_rows)]
            archive, packets, stats = build(profile, records, cases)
            queries = sorted({0,1,universe-1, *[key for row in key_rows[::max(1,length//8)] for key in row],
                              *[rng.randrange(universe) for _ in range(4)]})
            cuts = sorted({0,1,length//4,length//2,length-1,length})
            for count in cuts:
                for key in queries:
                    check_query(archive, count, key, cases, True)
                cases['original_checkpoints'] += 1
            sources_and_extensions(archive, cuts, cases)
            cut = length//2
            prefix, prefix_packets, _ = build(profile, records[:cut], cases)
            assert prefix_packets == packets[:cut]
            assert prefix.current() == archive.checkpoints[cut]
            for key in queries:
                assert prefix.latest(cut,key) == archive.latest(cut,key)
                cases['old_proofs_after_later_appends'] += 1
            stats.update(pattern=name, profile=profile[:2], max_table_blocks=max(
                (len(table.payloads) for manifest in archive.manifests[1:] for table in manifest.tables), default=0))
            result.append(stats)
    return result


def expect_poisoned(auditor, raw, packet, cp, cases):
    try:
        auditor.append(raw, packet, cp)
    except (ValueError, RuntimeError):
        pass
    else:
        raise AssertionError('invalid replay accepted')
    assert auditor.failed
    for action in (auditor.current, lambda: auditor.append(raw,packet,cp)):
        try:
            action()
        except ValueError:
            cases['rejected_failed_auditor_actions'] += 1
        else:
            raise AssertionError('failed auditor continued')


def failure_checks(cases):
    profile = [8,2,'a1'*32]
    rows = [raw_record(profile, keys, b'x') for keys in ((1,2),(),(2,3),(4,5),(1,6))]
    archive, packets, _ = build(profile, rows, cases)
    index = len(rows)-1
    packet, cp = packets[index], archive.checkpoints[index+1]
    mutations = []
    for mode in ('missing','extra','changed','step','event_start','version','syntax'):
        data = json.loads(packet)
        if mode == 'missing':
            data[3].pop()
        elif mode == 'extra':
            data[3].append('0'*64)
        elif mode == 'changed':
            data[3][0] = changed_hash(data[3][0])
        elif mode == 'step':
            data[1] += 1
        elif mode == 'event_start':
            data[2] += 1
        elif mode == 'version':
            data[0] = True
        mutations.append((mode, w.encode(data)+(b' ' if mode == 'syntax' else b''), rows[index], cp))
    mutations.append(('different_owned_bytes',packet,raw_record(profile,(1,7),b'x'),cp))
    altered = cp[:]
    altered[3] = changed_hash(altered[3])
    altered = w.checkpoint(profile,*altered[:4])
    mutations.append(('different_source_root',packet,rows[index],altered))
    for mode, bad_packet, raw, endpoint in mutations:
        auditor = Auditor(profile)
        for i in range(index):
            auditor.append(rows[i],packets[i],archive.checkpoints[i+1])
        expect_poisoned(auditor,raw,bad_packet,endpoint,cases)
        cases['rejected_audit_'+mode] += 1
    # Fail after one Event of a multiple-key raw record has already been built.
    for mode in ('missing_seed','callback_exception','cyclic_cap'):
        producer = Archive(profile)
        for raw in rows[:3]:
            producer.append(raw)
        saved = {(n,key):producer.latest(n,key) for n in range(4) for key in range(8)}
        before = producer.source.count
        pending = raw_record(profile,(7,8,9),b'pending')
        if mode == 'cyclic_cap':
            # A separate two-distinct-key fixture makes a parallel-edge graph.
            producer = Archive(profile)
            producer.append(raw_record(profile,(1,),b'first'))
            producer.max_trials = 1
            before = producer.source.count
            saved = {(n,key):producer.latest(n,key) for n in range(2) for key in range(4)}
            pending = raw_record(profile,(2,),b'second')
            target = [1,0,'P',2]
            for attempt in range(10000):
                seed = w.digest('cycle-fixture',profile,attempt)
                if w.endpoints(profile,seed,1,4) == w.endpoints(profile,seed,2,4):
                    break
            else:
                raise AssertionError('cycle fixture unavailable')

            def sampler(ref, trial):
                return seed if ref == target else w.digest('FIXTURE-SEED-NOT-SECURE',profile,ref,trial)
        else:
            def sampler(ref, trial, mode=mode):
                if w.interval(profile,ref)[1] >= before+2:
                    if mode == 'missing_seed':
                        return None
                    raise RuntimeError('fixture sampler failed')
                return w.digest('FIXTURE-SEED-NOT-SECURE',profile,ref,trial)
        try:
            producer.append(pending,sampler)
        except (ValueError,RuntimeError):
            pass
        else:
            raise AssertionError('producer failure did not occur')
        assert producer.failed
        if mode != 'cyclic_cap':
            assert producer.source.count == before+1
            cases['failure_after_partial_multikey_record'] += 1
        else:
            assert producer.source.count == before
        for (n,key), old_proof in saved.items():
            assert producer.latest(n,key) == old_proof
            assert w.verify_latest(profile,producer.checkpoints[n],key,old_proof)[0]
            cases['old_proofs_after_failed_append'] += 1
        for action in (producer.current,lambda:producer.append(pending)):
            try:
                action()
            except ValueError:
                cases['rejected_failed_producer_actions'] += 1
            else:
                raise AssertionError('failed producer continued')
        cases['producer_failure_'+mode] += 1


def unaudited_root_control(cases):
    """A root-only trust policy accepts a false set; own-byte replay rejects it."""
    profile = [8,1,'a1'*32]
    records = [raw_record(profile,(1,),b'x'),raw_record(profile,(1,),b'y')]
    archive, packets, _ = build(profile,records,cases)
    honest = archive.manifests[2]
    descriptors = json.loads(w.encode(honest.descriptors))
    distinct, seed, _ = descriptors[0][2]
    _, vertices, _ = w.geometry(distinct)
    payload = '0'*64
    descriptors[0][2][2] = w.digest('set-block',profile,vertices,0,payload)
    forged_manifest = Manifest(profile,2,descriptors)
    source = Chronicle(lambda l,r:w.digest('source-node',profile,l,r),w.digest('source-empty',profile))
    source.append(w.digest('source-leaf',profile,archive.events[0],archive.manifests[1].root))
    source.append(w.digest('source-leaf',profile,archive.events[1],forged_manifest.root))
    bad_cp = w.checkpoint(profile,2,2,archive.raw.roots[2],source.roots[2])
    birth = [archive.events[1],forged_manifest.root,source.inclusion(2,1)]
    table_open = [birth,descriptors[0],path(forged_manifest.tree,0)]
    free_open = [[0,payload,[]],[0,payload,[]]]
    proof = w.encode([1,None,[['table',table_open,[0,free_open]]],None])
    assert w.verify_latest(profile,bad_cp,1,proof) == (True,None)
    assert not w.verify_latest(profile,archive.checkpoints[2],1,proof)[0]
    auditor = Auditor(profile)
    auditor.append(records[0],packets[0],archive.checkpoints[1])
    expect_poisoned(auditor,records[1],packets[1],bad_cp,cases)
    cases['unaudited_root_acceptance_controls'] += 1
    cases['rejected_unaudited_root_by_replay'] += 1


def owner_boundary_attack(cases):
    rng = random.Random(0x01DE)
    profile = [16,2,'a1'*32]
    key_rows = [(0,)]+[(i+1,) for i in range(79)]
    for latest_position in range(7,70,5):
        rows = key_rows[:]
        rows[latest_position] = (0,)
        records = [raw_record(profile,row,bytes([i])) for i,row in enumerate(rows)]
        archive, _, _ = build(profile,records,cases)
        cp = archive.current()
        references = w.cover(profile,1,cp[1])
        target = next((ref for ref in references if ref[0] > 0 and
                       w.interval(profile,ref)[0] <= latest_position < w.interval(profile,ref)[1]),None)
        if target is None:
            continue
        manifest, offset, table = archive.table_for(target)
        selected = table.slot(0)
        candidates = list(range(cp[1]))
        rng.shuffle(candidates)
        for position in candidates:
            owner = archive.events[position][1]
            if table.begin <= position < table.end or owner == 0 or table.slot(owner) != selected:
                continue
            table_open = [archive.source_open(cp,manifest.end-1),manifest.descriptors[offset],path(manifest.tree,offset)]
            bad_piece = ['table',table_open,[1,table.open(0),archive.source_open(cp,position),table.open(owner)]]
            # Both source membership and the physical occupied-slot collision
            # are valid; only the interval predicate disqualifies this owner.
            assert w.checked_source(profile,cp,bad_piece[2][2]) == archive.events[position]
            assert w.checked_slot(profile,table.descriptor,0,table.open(0)) == w.checked_slot(profile,table.descriptor,owner,table.open(owner))
            pieces = [bad_piece if ref == target else archive.exclude(cp,0,ref) for ref in references]
            forged = w.encode([1,archive.source_open(cp,0),pieces,archive.raw_records[0].hex()])
            assert not w.verify_latest(profile,cp,0,forged)[0]
            cases['rejected_genuine_owner_outside_interval'] += 1
            return dict(latest=latest_position,claimed=0,owner=position,interval=[table.begin,table.end],
                        selected_vertex=selected[0])
    raise AssertionError('outside-interval owner control not found')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence',type=Path,default=HERE/'temporal-manifest-evidence.json')
    args = parser.parse_args()
    names = ['check_temporal_manifest.py','temporal_manifest_wire.py','temporal_manifest_model.py','check_temporal_prefix_suffix.py']
    fingerprints = {str((HERE/name).relative_to(REPO)):hashlib.sha256((HERE/name).read_bytes()).hexdigest() for name in names}
    result = dict(kind='temporal-manifest-owned-byte-replay-and-detached-relation-screen',passed=False,
                  sources_sha256=fingerprints,
                  scope='Actual raw and augmented Merkle roots; multi-key/empty-record projection; table manifests; packed EF/cycle helpers; detached latest/history/source/extension proofs; independent own-byte BFS replay and failure checks',
                  limits='No signatures/certification policy, deployed CT format, secure adaptive seeding, native allocation or runtime comparison. Python big-int select/popcount are not the constant-time succinct primitive; latest/history discovery scans are reference routines, not a claimed directory time bound. No SOTA or quantum security level is established.',
                  trust_control='One deliberately invalid table is accepted only under an unaudited substituted root; the independent replay must reject that root before any attestation could be issued.')
    cases = Counter()
    try:
        cover_checks(cases)
        exhaustive(cases)
        result['patterns'] = patterns(cases)
        failure_checks(cases)
        unaudited_root_control(cases)
        result['owner_boundary_attack'] = owner_boundary_attack(cases)
        for name,value in fingerprints.items():
            assert hashlib.sha256((REPO/name).read_bytes()).hexdigest() == value
        for required in ('piece_leaf','piece_free','piece_collision','rejected_genuine_owner_outside_interval',
                         'rejected_unaudited_root_by_replay','old_proofs_after_failed_append'):
            assert cases[required] > 0
        assert max(row['max_table_blocks'] for row in result['patterns']) > 1
        result['passed'] = True
    except BaseException as error:
        result['failure'] = dict(type=type(error).__name__,message=str(error))
        raise
    finally:
        result['cases'] = dict(sorted(cases.items()))
        args.evidence.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(passed=True,cases=result['cases'],patterns=len(result['patterns']),
                         owner_boundary_attack=result['owner_boundary_attack'],evidence=str(args.evidence))))


if __name__ == '__main__':
    main()
