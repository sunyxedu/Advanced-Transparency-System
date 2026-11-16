#!/usr/bin/env python3
"""Exact FIFO update-proof relation and accepted-sequence cost ledgers."""

import argparse
from collections import Counter
from dataclasses import replace
import json
from pathlib import Path
import random

import fifo_buffer_archive as fifo
import fifo_transition as trans


def reject(verifier, slot, proof, counts, name):
    before = verifier.pin, verifier.accepted
    assert verifier.advance(slot, proof) is False, name
    assert (verifier.pin, verifier.accepted) == before, name
    counts[name] += 1


def sequences(length, prefix=(), slots=0):
    if length == 0:
        yield prefix
    else:
        for slot in range(min(slots+1, 3)):
            yield from sequences(length-1, prefix+(slot,), max(slots, slot+1))


def exercise(profile, assignments, counts, negative):
    writer, reference = trans.Writer(profile), fifo.Tree(profile)
    clean, checked = trans.Verifier(profile), trans.Verifier(profile)
    values, packets, snapshots, histories = [], [], [], []
    proof_bytes = 0
    for ordinal, slot in enumerate(assignments):
        old_snapshot = writer.snapshot()
        proof = writer.append_proven(slot)
        expected = reference.append(slot)
        assert proof.after == expected.pin and writer.image() == reference.image()
        if negative and (ordinal < 22 or ordinal % 11 == 0):
            reject(checked, slot, replace(proof, after=replace(proof.after, root=b'\xff'*profile.digest_bytes)),
                   counts, 'claimed_new_root_rejections')
            reject(checked, slot ^ 1, proof, counts, 'different_assignment_rejections')
            reject(checked, proof.before.slots+1, proof, counts, 'skipped_slot_rejections')
            reject(checked, True, proof, counts, 'bool_slot_rejections')
            reject(checked, slot, replace(proof, after=replace(proof.after, rows=proof.after.rows+1)),
                   counts, 'claimed_count_rejections')
            reject(checked, slot, replace(proof, frames=proof.frames[:-1]),
                   counts, 'missing_receive_rejections')
            reject(checked, slot, replace(proof, frames=proof.frames+(fifo.Frame(None, None, ()),)),
                   counts, 'extra_receive_rejections')
            for index, frame in enumerate(proof.frames):
                if frame.header is not None:
                    bad = replace(frame, header=frame.header[:-1]+bytes([frame.header[-1] ^ 1]))
                    reject(checked, slot, replace(proof, frames=proof.frames[:index]+(bad,)+proof.frames[index+1:]),
                           counts, 'changed_old_header_rejections')
                if frame.chunks:
                    for bad in (replace(frame, chunks=frame.chunks[:-1]),
                                replace(frame, chunks=frame.chunks+(frame.chunks[-1],)),
                                replace(frame, chunks=(b'bad',)+frame.chunks[1:])):
                        reject(checked, slot, replace(proof, frames=proof.frames[:index]+(bad,)+proof.frames[index+1:]),
                               counts, 'changed_old_chunk_rejections')
                if frame.directory is not None:
                    bad = replace(frame, directory=None)
                    reject(checked, slot, replace(proof, frames=proof.frames[:index]+(bad,)+proof.frames[index+1:]),
                           counts, 'missing_old_directory_rejections')
                if index >= 5:
                    break
            if len(proof.frames) > 1:
                frames = (proof.frames[-1],)+proof.frames[1:-1]+(proof.frames[0],)
                # Identical fresh-node markers can be equal; swapping two equal
                # frames does not change a packet and is not a forgery.
                if frames != proof.frames:
                    reject(checked, slot, replace(proof, frames=frames), counts, 'reordered_receive_rejections')
            old_head = old_snapshot.root
            if (old_head is not None and old_head.chain is not None and
                    proof.frames[0].header == old_head.body and not proof.frames[0].chunks):
                first = replace(proof.frames[0], chunks=(old_head.chain.body,))
                reject(checked, slot, replace(proof, frames=(first,)+proof.frames[1:]),
                       counts, 'unneeded_authentic_full_tail_rejections')
        assert clean.advance(slot, proof) and checked.advance(slot, proof)
        assert clean.pin == checked.pin == expected.pin
        if slot == len(values):
            values.append(ordinal)
        else:
            values[slot] = ordinal
        assert writer.image() == dict(enumerate(values))
        if negative:
            reject(checked, slot, proof, counts, 'stale_update_rejections')
        packets.append((slot, proof))
        snapshots.append(writer.snapshot())
        histories.append(tuple(values))
        proof_bytes += proof.body_bytes()
        counts['accepted_transitions'] += 1

    actual = writer.accounting()
    r, j, f, g = writer.rows, actual.get('child_receives', 0), actual.get('flushes', 0), actual.get('growths', 0)
    p, b, B, w, d = profile.pack, profile.threshold, profile.degree, profile.word_bytes, profile.digest_bytes
    work = clean.work
    assert work['frames'] == r+j and work['flushes'] == f
    assert work['full_old_pairs'] < b*f or f == 0
    assert work['partial_old_pairs'] <= (p-1)*(r+j)
    assert work['decoded_pairs'] == work['full_old_pairs']+work['partial_old_pairs']
    assert work['old_directory_slots'] <= B*f
    assert work['growth_directory_slots'] == B*g and work['new_directory_slots'] == B*f
    header_bytes, chunk_bytes, directory_bytes = 1+5*w+2*(1+d), 1+5*w+1+d+2*p*w, 1+2*w+B*(1+d)
    # Conservative exact body envelope: at most one partial tail per receive,
    # or at most ceil((b-1)/p) full-old chunks and one directory per flush.
    byte_bound = ((r+j)*(header_bytes+chunk_bytes)+
                  f*(((b+p-2)//p)*chunk_bytes+directory_bytes))
    assert proof_bytes <= byte_bound
    counts['amortized_update_proof_ledgers'] += 1
    counts['disclosed_full_old_pairs'] += work['full_old_pairs']
    counts['disclosed_partial_old_pairs'] += work['partial_old_pairs']
    counts['accepted_receive_frames'] += work['frames']
    counts['accepted_flushes'] += f
    writer.detach()
    reference.detach()
    detached = trans.Verifier(profile)
    for slot, packet in packets:
        assert detached.advance(slot, packet)
        counts['detached_update_replays'] += 1
    if negative:
        for saved, oracle in zip(snapshots, histories):
            requested = tuple(sorted({0, len(oracle)//2, len(oracle)-1}))
            packet = fifo.prove_batch(saved, requested)
            assert fifo.verify_batch(saved.pin, requested, packet) == tuple(oracle[s] for s in requested)
            counts['detached_original_root_queries'] += len(requested)
    return dict(degree=B, pack=p, threshold=b, assignments=r, slots=len(values),
                receive_frames=r+j, flushes=f, proof_body_bytes=proof_bytes,
                conservative_body_byte_bound=byte_bound,
                verifier_hash_input_bytes=work['hash_input_bytes'],
                failed_and_valid_verifier_hash_input_bytes=checked.work['hash_input_bytes'],
                full_old_pairs=work['full_old_pairs'], partial_old_pairs=work['partial_old_pairs'])


def limits(counts):
    p = fifo.Profile(bits=8, digit_bits=1, pack=1, threshold=2, digest_bytes=16)
    writer, verifier = trans.Writer(p), trans.Verifier(p)
    for _ in range((1 << p.bits)-1):
        packet = writer.append_proven(0)
        assert verifier.advance(0, packet)
    false = trans.Update(verifier.pin, replace(verifier.pin, rows=1 << p.bits), ())
    reject(verifier, 0, false, counts, 'row_counter_exhaustion_rejections')
    wrong = trans.Verifier(replace(p, digest_bytes=32))
    fresh = trans.Writer(p).append_proven(0)
    reject(wrong, 0, fresh, counts, 'cross_profile_rejections')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('Assertions are part of this diagnostic; run without -O.')
    counts = Counter()
    small = fifo.Profile(bits=12, digit_bits=1, pack=1, threshold=2, digest_bytes=16)
    for assignment in sequences(7):
        exercise(small, assignment, counts, False)
        counts['exhaustive_assignment_sequences'] += 1
    profiles = []
    for p in (small,
              fifo.Profile(bits=16, digit_bits=2, pack=3, threshold=13),
              fifo.Profile(bits=18, digit_bits=3, pack=2, threshold=17),
              fifo.Profile(bits=16, digit_bits=4, pack=4, threshold=64),
              fifo.Profile(bits=16, digit_bits=1, pack=16, threshold=32)):
        rng = random.Random(16112026+p.degree+p.pack)
        slots, assignment = 0, []
        for step in range(700):
            if step % 4 == 0:
                slot, slots = slots, slots+1
            else:
                slot = 0 if step % 3 else rng.randrange(slots)
            assignment.append(slot)
        assignment.extend([0]*180)
        profiles.append(exercise(p, assignment, counts, True))
    limits(counts)
    result = dict(status='passed', counts=dict(counts), profiles=profiles,
                  only_old_pin_is_trusted=True, writer_mutation_not_used_by_verifier=True,
                  cached_raw_comparator_implemented=False,
                  claims_complete_sota=False, claims_novelty=False, timing_run=False)
    text = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(text)
    print(text, end='')


if __name__ == '__main__':
    main()
