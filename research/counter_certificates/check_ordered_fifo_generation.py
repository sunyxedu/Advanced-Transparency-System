"""Check duplicate-preserving FIFO ranks, carry counts and detached old proofs."""

import argparse
from collections import Counter
from dataclasses import replace
from itertools import product
import json
from pathlib import Path
from random import Random

from ordered_fifo_generation import Archive, Buffer, Profile, verify


def answer(pending, key):
    return next((row for slot, row in reversed(pending) if slot == key), None)


def rejected(p, root, key, proof, counts):
    try:
        verify(p, root, key, proof)
    except ValueError:
        counts['integrity_rejections'] += 1
        return
    raise AssertionError('accepted an invalid local proof')


def check_query(archive, root, pending, key, counts):
    p, work = archive.p, Counter()
    proof = archive.prove(root, key, work)
    assert verify(p, root, key, proof) == answer(pending, key)
    assert len(proof.openings) <= 2 and work['direct_slot_probes'] <= len(pending).bit_length()
    assert sum(len(op.pairs) for op in proof.openings) <= 2*p.pack
    assert len(proof.peaks) <= (len(pending)//p.pack).bit_length()
    counts['verified_queries'] += 1
    counts['two_adjacent_ranks'] += len(proof.openings) == 2
    counts['latest_among_duplicates'] += sum(slot == key for slot, _ in pending) > 1
    counts['mixed_sealed_and_partial_proofs'] += bool(
        proof.peaks and any(len(op.pairs) < p.pack for op in proof.openings))
    return proof


def audit_image(archive, root, pending, counts):
    p, header = archive.p, archive.headers[root]
    order = [p.at(header, rank) for rank in range(header.count)]
    assert order == sorted(range(len(pending)), key=lambda j: (pending[j][0], j))
    image = archive.retain([root])
    full, partial = divmod(len(pending), p.pack)
    assert len(image.headers) == 1 and len(image.full_at) == full
    assert len(image.folds) == full.bit_count()
    assert len(image.branches) == full - full.bit_count()
    assert len(image.chunks) == full + int(bool(partial))
    counts['exact_reachable_images'] += 1
    return image


def exhaustive(counts):
    p = Profile(4, 2)
    for keys in product((1, 4, 9), repeat=4):
        # Each composition is a different grouping of the same chronological stream.
        for mask in range(8):
            archive = Archive(p)
            buffer = Buffer(archive, 5)
            first, pending = 0, []
            for j in range(4):
                if j < 3 and not (mask >> j) & 1:
                    continue
                batch = [(keys[i], i) for i in range(first, j + 1)]
                first = j + 1
                pending.extend(batch)
                released = buffer.receive(batch)
                if len(pending) == p.capacity:
                    assert released == tuple(pending)
                    pending = []
                else:
                    assert not released
                root = buffer.publish(p.nil)
                image = audit_image(archive, root, pending, counts)
                for key in (0, 1, 3, 4, 8, 9, 10):
                    check_query(image, root, pending, key, counts)
            counts['exhaustive_arrival_groupings'] += 1


def exercise(capacity, pack, counts):
    rng = Random(38191 + capacity*pack)
    p = Profile(capacity, pack)
    archive, history = Archive(p), []
    buffer = Buffer(archive, 19)
    pending, next_row, expected_seals, expected_inner = [], 0, 0, 0
    root = buffer.publish(p.nil)
    history.append((root, ()))
    sequences = [[1, 4, 4, 9, 4, 2, 0, 7, 5, 4, 8, 4, 0, 3, 9][i:i+1]
                 for i in range(capacity-1)]
    sequences += [[rng.randrange(11) for _ in range(rng.randint(1, capacity))]
                  for _ in range(48)]
    for index, keys in enumerate(sequences, 1):
        batch = [(key, next_row + 2*i) for i, key in enumerate(keys)]
        next_row = batch[-1][1] + 2
        old_chunks = len(pending)//pack
        all_pairs = pending + batch
        released = buffer.receive(batch)
        if len(all_pairs) >= capacity:
            assert released == tuple(all_pairs[:capacity])
            counts['nonempty_suffix_resets'] += len(all_pairs) > capacity
            pending = all_pairs[capacity:]
            old_chunks = 0
        else:
            assert not released
            pending = all_pairs
        new_chunks = len(pending)//pack
        expected_seals += new_chunks - old_chunks
        expected_inner += new_chunks - new_chunks.bit_count() - old_chunks + old_chunks.bit_count()
        assert buffer.pending == pending
        root = buffer.publish(p.hash(b'D', index.to_bytes(8, 'big')))
        image = audit_image(archive, root, pending, counts)
        history.append((root, tuple(pending)))
        for key in (0, 4, 5, 8, 11):
            check_query(image, root, pending, key, counts)
    assert buffer.work['sealed_chunks'] == expected_seals == buffer.work['fold_hashes']
    assert buffer.work['inner_hashes'] == expected_inner <= expected_seals
    assert buffer.work['tail_hashes'] <= buffer.work['receives']
    counts.update(buffer.work)

    # Keep sparse cuts from different generations, discard every mutable writer and
    # every reference to the all-versions archive before operating on the old ones.
    selected = history[::3] + [history[capacity-1]]
    live = archive.retain(root for root, _ in selected)
    assert len(live.headers) < len(archive.headers)
    assert len(live.full_at) == sum(len(record[3]) == pack for record in live.chunks.values())
    del buffer, archive, image
    other = Profile(capacity, 2 if pack == 1 else 1)
    for root, pending in selected:
        for key in range(12):
            proof = check_query(live, root, pending, key, counts)
            counts['detached_old_queries'] += 1
            rejected(other, root, key, proof, counts)
            rejected(p, root, key, replace(proof, header=replace(proof.header,
                     generation=proof.header.generation+1)), counts)
            if proof.openings:
                first, *rest = proof.openings
                rejected(p, root, key, replace(proof, openings=tuple(rest)), counts)
                changed = tuple((slot, row + 1) for slot, row in first.pairs)
                rejected(p, root, key, replace(proof, openings=(replace(first, pairs=changed),
                         *rest)), counts)
            if proof.peaks:
                rejected(p, root, key, replace(proof, peaks=proof.peaks[1:]), counts)
            # A hit at a nonfinal duplicate cannot establish the strict right boundary.
            matches = [r for r in range(len(pending))
                       if pending[p.at(proof.header, r)][0] == key]
            if len(matches) >= 2:
                earlier = matches[-2] + 1
                rejected(p, root, key, live.open_boundary(root, earlier), counts)
                counts['authenticated_earlier_duplicate_rejections'] += 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--json', type=Path)
    args = parser.parse_args()
    counts = Counter()
    exhaustive(counts)
    profiles = ((4, 1), (4, 2), (8, 1), (8, 3), (16, 2))
    for capacity, pack in profiles:
        exercise(capacity, pack, counts)
    assert all(counts[k] > 0 for k in ('latest_among_duplicates', 'two_adjacent_ranks',
               'mixed_sealed_and_partial_proofs', 'nonempty_suffix_resets',
               'authenticated_earlier_duplicate_rejections'))
    result = dict(passed=True, profiles=profiles, counts=dict(sorted(counts.items())),
                  checked_source_certification=False, timing_run=False, complete_sota_confirmed=False)
    output = json.dumps(result, indent=2, sort_keys=True)
    if args.json:
        args.json.write_text(output + '\n')
    print(output)


if __name__ == '__main__':
    main()
