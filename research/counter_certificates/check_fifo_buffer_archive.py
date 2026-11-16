#!/usr/bin/env python3
"""Check real FIFO transitions, detached batches and exact shared-path counts."""

import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path
from random import Random

from fifo_buffer_archive import (Frame, Pin, Profile, Snapshot, Tree, packet_bytes,
                                 prove_batch, verify_batch)


def reject(action):
    try:
        action()
    except ValueError:
        return
    raise AssertionError('invalid operation accepted')


def flip(body):
    return body[:-1]+bytes((body[-1] ^ 1,))


def check_answer(saved, expected, queries, counts):
    work, producer = Counter(), Counter()
    packet = prove_batch(saved, queries, producer)
    answer = verify_batch(saved.pin, queries, packet, work)
    assert answer == tuple(expected.get(slot) for slot in queries)
    B, height, k = saved.pin.profile.degree, saved.pin.height, len(queries)
    union = set()
    for slot in queries:
        for depth in range(height):
            width = B**(height-depth)
            union.add((depth, slot//width))
    exact_sum = sum(min(B**d, k) for d in range(height))
    assert work['internal_nodes'] <= len(union) <= exact_sum
    assert work['frames'] <= len(union)+k
    assert work['dispatch_visits'] <= k*height
    for depth in range(height):
        assert work['depth_'+str(depth)] <= len({node for d, node in union if d == depth})
    counts['batch_queries'] += 1
    counts['answers'] += len(queries)
    counts['absence_answers'] += sum(x is None for x in answer)
    counts['union_bounds'] += 1
    counts['verified_body_bytes'] += packet_bytes(packet)
    counts['verification_hash_input_bytes'] += work['hash_input_bytes']
    counts['scan_nodes'] += work['scan_nodes']
    counts['sort_nodes'] += work['sort_nodes']
    return packet, work


def malformed(saved, queries, packet, counts):
    if not packet:
        return
    pin, first = saved.pin, packet[0]
    bad = [packet[:-1], packet+(first,),
           (replace(first, header=flip(first.header)),)+packet[1:],
           (replace(first, header=first.header+b'\0'),)+packet[1:]]
    if first.directory:
        bad.append((replace(first, directory=flip(first.directory)),)+packet[1:])
        bad.append((replace(first, directory=None),)+packet[1:])
    if first.chunks:
        bad.append((replace(first, chunks=first.chunks[:-1]),)+packet[1:])
        bad.append((replace(first, chunks=(flip(first.chunks[0]),)+first.chunks[1:]),)+packet[1:])
        bad.append((replace(first, chunks=first.chunks+(first.chunks[-1],)),)+packet[1:])
    if len(packet) > 1:
        bad.append((packet[1], packet[0])+packet[2:])
    for candidate in bad:
        reject(lambda: verify_batch(pin, queries, candidate))
        counts['malformed_packet_rejections'] += 1
    reject(lambda: verify_batch(replace(pin, root=flip(pin.root)), queries, packet))
    if pin.rows+1 < 1 << pin.profile.bits:
        reject(lambda: verify_batch(replace(pin, rows=pin.rows+1), queries, packet))
        counts['original_cut_count_rejections'] += 1
    altered = replace(pin.profile, digest_bytes=64 if pin.profile.digest_bytes != 64 else 32)
    reject(lambda: verify_batch(replace(pin, profile=altered), queries, packet))
    counts['root_or_profile_rejections'] += 2
    # Private object references are advice. Changing one while retaining the
    # authenticated directory bytes cannot replace the actual child proof.
    if len(packet) > 1 and saved.root.directory:
        children = list(saved.root.directory.children)
        for i, child in enumerate(children):
            if child and child.body == packet[1].header:
                children[i] = None
                directory = replace(saved.root.directory, children=tuple(children))
                corrupt = replace(saved, root=replace(saved.root, directory=directory))
                incomplete = prove_batch(corrupt, queries)
                reject(lambda: verify_batch(pin, queries, incomplete))
                counts['private_child_rejections'] += 1
                break


def fixtures(counts):
    result = []
    profiles = (Profile(12, 1, 1, 2, 16), Profile(12, 2, 2, 8, 32),
                Profile(12, 3, 3, 24, 32), Profile(16, 4, 4, 64, 64))
    for fixture, p in enumerate(profiles):
        tree, image = Tree(p), {}
        saved = [(tree.snapshot(), {})]
        frozen = []
        trace = list(range(75))
        rng = Random(1919+fixture)
        trace += [slot for i in range(180) for slot in
                  (0, i % 75, rng.randrange(75), i % 75)]
        trace += [74]*31
        for i, slot in enumerate(trace):
            snapshot = tree.append(slot)
            image[slot] = i
            saved.append((snapshot, dict(image)))
            if i % 11 == 0:
                assert tree.image() == image
                tree.accounting()
                counts['independent_current_images'] += 1
            if i % 37 == 0:
                qs = tuple(sorted({0, slot, snapshot.pin.capacity-1}))
                frozen.append((snapshot, qs, prove_batch(snapshot, qs)))
        accounting = tree.accounting()
        assert accounting['hash_calls'] == (accounting['headers']+accounting['chunks']+
                                             accounting['directories'])
        body_bytes = sum(len(x.body) for objects in
                         (tree.headers, tree.chunks, tree.directories) for x in objects)
        assert accounting['hash_input_bytes'] == (
            body_bytes+(len(b'ats/fifo-body/v1\0')+32)*accounting['hash_calls'])
        counts['exact_variable_hash_input_checks'] += 1
        tree.detach()
        reject(lambda: tree.append(0))
        reject(tree.image)
        reject(tree.snapshot)
        counts['detached_current_states'] += 1
        for snapshot, qs, original in frozen:
            assert prove_batch(snapshot, qs) == original
            counts['exact_old_packet_equalities'] += 1
        rng.shuffle(saved)
        for i, (snapshot, expected) in enumerate(saved):
            cap = snapshot.pin.capacity
            qs = tuple(sorted({0, cap-1, rng.randrange(cap)}))
            packet, _ = check_answer(snapshot, expected, qs, counts)
            counts['original_roots_checked'] += 1
            if i % 23 == 0:
                all_slots = tuple(range(cap))
                full, batch_work = check_answer(snapshot, expected, all_slots, counts)
                independent = [prove_batch(snapshot, (slot,)) for slot in all_slots]
                assert packet_bytes(full) <= sum(map(packet_bytes, independent))
                assert len(full) <= sum(map(len, independent))
                if cap > 1 and snapshot.pin.rows:
                    assert packet_bytes(full) < sum(map(packet_bytes, independent))
                    counts['strict_same_root_sharing_cases'] += 1
                for slot, single in enumerate(independent):
                    assert verify_batch(snapshot.pin, (slot,), single) == (expected.get(slot),)
                    counts['independent_single_answers'] += 1
                malformed(snapshot, all_slots, full, counts)
            if i % 41 == 0:
                check_answer(snapshot, expected, (), counts)
                malformed(snapshot, qs, packet, counts)
        result.append({'profile': {k: v for k, v in vars(p).items() if k != '_context'},
                       'accounting': accounting})
    return result


def exhaustive_subsets(counts):
    tree, image = Tree(Profile(12, 2, 1, 4, 32)), {}
    for slot in list(range(16))+list(range(15, -1, -1))+[0, 7, 2, 14, 7]:
        saved = tree.append(slot); image[slot] = saved.pin.rows-1
    tree.detach()
    for k in range(6):
        for qs in combinations(range(16), k):
            check_answer(saved, image, qs, counts)
            counts['exhaustive_subsets'] += 1


def fresh_movement(counts):
    rows = []
    for k in (1, 2, 3):
        B = 1 << k
        for pack in (1, 2, 3):
            p = Profile(12, k, pack, B*pack, 32)
            D = 256 if k != 3 else 512
            tree = Tree(p)
            for slot in range(D):
                tree.append(slot)
            height = tree.height
            unique = []
            for slot in range(1, D):
                tree.append(0)  # Explicit repeated source-marker slot.
                unique.append(tree.rows)
                tree.append(slot)
            assert tree.height == height
            checked = []
            for depth in range(1, height+1):
                capacity_above = (p.threshold-1)*(B**depth-1)//(B-1)
                lower = max(0, D-1-capacity_above)
                arrived = sum(tree.moves[row] >= depth for row in unique)
                assert arrived >= lower
                counts['distinct_fresh_movement_depth_bounds'] += 1
                checked.append({'depth': depth, 'actual_fresh_arrivals': arrived,
                                'conservation_lower': lower})
            tree.accounting()
            rows.append({'B': B, 'pack': pack, 'slots': D, 'depths': checked})
    return rows


def root_partition(counts):
    tree, current, groups = Tree(Profile(12, 2, 2, 8, 32)), {}, []
    for slot in range(64):
        s = tree.append(slot); current[slot] = s.pin.rows-1
    qs = tuple(range(0, 64, 3))
    for epoch in range(12):
        for i in range(32):
            slot = (i*17+epoch*5) % 64
            s = tree.append(slot); current[slot] = s.pin.rows-1
        groups.append((s, dict(current), prove_batch(s, qs)))
    tree.detach()
    for snapshot, expected, packet in groups:
        assert verify_batch(snapshot.pin, qs, packet) == tuple(expected[s] for s in qs)
        counts['separate_original_root_groups'] += 1
    for old, new in zip(groups, groups[1:]):
        reject(lambda: verify_batch(new[0].pin, qs, old[2]))
        counts['cross_root_substitution_rejections'] += 1
    return {'groups': len(groups), 'requests_per_group': len(qs),
            'total_group_body_bytes': sum(packet_bytes(x[2]) for x in groups),
            'last_group_body_bytes': packet_bytes(groups[-1][2]),
            'root_bytes_are_not_substitutable': True}


def guards(counts):
    for fields in ((8, 3, 1, 8, 32), (16, 2, 0, 8, 32),
                   (16, 2, 3, 8, 32), (16, 2, 2, 8, 3), (True, 1, 1, 2, 32)):
        reject(lambda: Profile(*fields)); counts['guard_rejections'] += 1
    tree = Tree(Profile(8, 1, 1, 2, 16))
    for _ in range(255):
        saved = tree.append(0)
    before = saved
    for slot in (0, 2, -1, True):
        reject(lambda: tree.append(slot)); counts['guard_rejections'] += 1
        assert tree.snapshot() == before
    for qs in ((True,), (1,), (0, 0), [-1]):
        reject(lambda: verify_batch(saved.pin, qs, ())); counts['guard_rejections'] += 1


def authenticated_grammar(counts):
    """Rehash malformed bodies so rejection tests the parser after binding.

    These fabricated pins do not carry source certification. They exercise
    framing invariants, not authenticity of an arbitrary raw-to-index relation.
    """
    p = Profile(12, 2, 2, 8, 32)
    w, optional = p.number, p.optional

    def header(lo=0, h=2, last=7, gen=0, length=0, chain=None, directory=None):
        return (b'H'+b''.join(w(x) for x in (lo, h, last, gen, length))+
                optional(chain)+optional(directory))

    def packet(body, directory=None, chunks=()):
        pin = Pin(p, 8, 8, 2, p.digest(body))
        return pin, (Frame(body, directory, chunks),)

    malformed = [packet(header(lo=1)), packet(header(h=1)), packet(header(last=8)),
                 packet(header(gen=9)), packet(header(length=8)),
                 packet(header(chain=bytes(32))), packet(header()+b'\0')]
    for directory in (b'D'+w(1)+w(2)+b'\0'*4,
                      b'D'+w(0)+w(2)+b'\0'*3,
                      b'D'+w(0)+w(2)+b'\0'*4+b'\0',
                      b'D'+w(0)+w(2)+b'\2'+b'\0'*3):
        malformed.append(packet(header(directory=p.digest(directory)), directory))
    for lo, h, gen, start, pairs in ((1, 2, 0, 0, ((1, 2),)),
                                    (0, 1, 0, 0, ((0, 2),)),
                                    (0, 2, 1, 0, ((0, 2),)),
                                    (0, 2, 0, 1, ((0, 2),)),
                                    (0, 2, 0, 0, ((0, 2), (0, 2))),
                                    (0, 2, 0, 0, ((0, 8),)),
                                    (0, 2, 0, 0, ((16, 2),))):
        chunk = (b'C'+b''.join(w(x) for x in (lo, h, gen, start, len(pairs)))+
                 optional(None)+b''.join(w(x) for pair in pairs for x in pair))
        malformed.append(packet(header(length=len(pairs), chain=p.digest(chunk)),
                                chunks=(chunk,)))
    for pin, frames in malformed:
        reject(lambda: verify_batch(pin, (0,), frames))
        counts['hash_valid_grammar_rejections'] += 1
    chunk = (b'C'+b''.join(w(x) for x in (0, 2, 0, 0, 2))+optional(None)+
             b''.join(w(x) for x in (0, 2, 0, 5)))
    pin, frames = packet(header(length=2, chain=p.digest(chunk)), chunks=(chunk,))
    assert verify_batch(pin, (0,), frames) == (5,)
    counts['chronological_duplicate_slot_cases'] += 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', type=Path, required=True)
    args = parser.parse_args()
    counts = Counter()
    examples = fixtures(counts)
    exhaustive_subsets(counts)
    movement = fresh_movement(counts)
    partition = root_partition(counts)
    guards(counts)
    authenticated_grammar(counts)
    assert counts['scan_nodes'] and counts['sort_nodes'] and counts['private_child_rejections']
    sources = {p.name: sha256(p.read_bytes()).hexdigest() for p in
               (Path(__file__), Path(__file__).with_name('fifo_buffer_archive.py'))}
    evidence = {'kind': 'exact-original-root-fifo-batch-comparator', 'passed': True,
                'counts': dict(counts), 'fixtures': examples, 'fresh_movement': movement,
                'separate_root_partition': partition, 'source_sha256': sources,
                'not_validated': ['full raw adapter', 'cryptographic certification',
                                  'concrete security', 'SOTA or novelty',
                                  'native allocation', 'streaming verifier memory',
                                  'runtime performance', 'cross-version optimal caching']}
    args.evidence.write_text(json.dumps(evidence, indent=2)+'\n')
    print(json.dumps({'passed': True, **counts}, sort_keys=True))


if __name__ == '__main__':
    main()
