#!/usr/bin/env python3
"""Check capacity-capped FIFO updates, old openings and explicit work counts.

This is exact correctness/accounting, not a timing experiment or a lower bound.
"""

import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import random

import cached_binary_fifo as cached
import check_fifo_transition as previous
import fifo_buffer_archive as fifo
import fifo_transition as transition


def rejected(call):
    try:
        call()
    except (AssertionError, ValueError, TypeError, IndexError):
        return
    raise AssertionError('malformed input accepted')


def live_invariants(tree):
    """Check mutable controls against the current immutable image, not history."""
    def visit(node):
        assert node.header.chain is node.chain and node.header.directory is node.directory
        if not node.height:
            assert not node.pending and not node.children and node.chain is None
            return
        assert len(node.pending) < tree.p.threshold_at(node.height)
        chunks, chain = [], node.chain
        while chain:
            chunks.append(chain.pairs)
            chain = chain.previous
        assert tuple(pair for group in reversed(chunks) for pair in group) == tuple(node.pending)
        if node.directory:
            assert node.directory.children == tuple(
                node.children[i].header if i in node.children else None
                for i in range(tree.p.degree))
        else:
            assert not node.children
        for child in node.children.values():
            visit(child)
    visit(tree.root)


def exercise(profile, counts):
    writer, stream_writer = transition.Writer(profile), transition.Writer(profile)
    verifier = transition.Verifier(profile)
    rng = random.Random(917+profile.degree)
    assignments = list(range(85))+[0]*250
    assignments += [rng.randrange(85) for _ in range(400)]+[1]*200
    values, saved, stream_work = [], [], Counter()
    repeated, bytes_in = 0, 0
    for row, slot in enumerate(assignments):
        before_split = writer.work['split_receives']
        proof = writer.append_proven(slot)
        assert verifier.advance(slot, proof)
        emitted = []
        before, after = stream_writer.append_streamed(slot, emitted.append)
        assert (before, after, tuple(emitted)) == (proof.before, proof.after, proof.frames)
        work = Counter()
        assert transition.compute_stream(before, slot, iter(emitted), work) == after
        assert work['max_live_receives'] <= after.height+1
        stream_work.update(work)
        bytes_in += proof.body_bytes()
        if writer.work['split_receives'] > before_split:
            changes = []
            assert transition.compute(before, slot, proof.frames, changes=changes) == after
            visits = Counter((c.lo, c.level) for c in changes)
            assert max(visits.values()) > 1
            repeated += 1
            # A genuine intermediate frame is not interchangeable with the
            # next frame for a repeated visit to the same logical interval.
            if proof.frames[0] != proof.frames[-1]:
                bad = replace(proof, frames=proof.frames[::-1])
                isolated = transition.Verifier(profile)
                isolated.pin = before
                previous.reject(isolated, slot, bad, counts, 'split_order_rejections')
        if slot == len(values):
            values.append(row)
        else:
            values[slot] = row
        assert writer.image() == dict(enumerate(values))
        live_invariants(writer)
        if row < 12 or row % 23 == 0 or row+1 == len(assignments):
            saved.append((writer.snapshot(), tuple(values)))
    actual = writer.accounting()
    assert repeated and actual['split_receives']
    assert actual['flush_capacity_sum'] == verifier.work['flush_capacity_sum']
    assert actual['split_receives'] == verifier.work['split_receives']
    assert actual['flush_capacity_sum'] < profile.threshold*actual['flushes']
    assert stream_work['frames'] == verifier.work['frames']
    assert stream_work['hash_input_bytes'] == verifier.work['hash_input_bytes']
    objects = writer.headers+writer.chunks+writer.directories
    framing = len(b'ats/fifo-body/v1\0')+len(profile.context)
    assert actual['hash_calls'] == len(objects)
    assert actual['hash_input_bytes'] == sum(framing+len(o.body) for o in objects)
    assert actual['moved_pairs'] <= sum(writer.initial_heights)
    writer.detach()
    stream_writer.detach()
    for snapshot, oracle in saved:
        requested = tuple(range(min(len(oracle)+3, snapshot.pin.capacity)))
        packet = fifo.prove_batch(snapshot, requested)
        expected = tuple(oracle[s] if s < len(oracle) else None for s in requested)
        assert fifo.verify_batch(snapshot.pin, requested, packet) == expected
        counts['detached_old_slot_queries'] += len(requested)
    counts['streamed_updates'] += len(assignments)
    counts['updates_with_repeated_child_visits'] += repeated
    return dict(profile={k: v for k, v in vars(profile).items() if k != '_context'},
                assignments=len(assignments), work=actual,
                verifier_work=dict(verifier.work), update_body_bytes=bytes_in)


def guards(counts):
    p = fifo.Profile(bits=8, digit_bits=1, pack=1, threshold=31, digest_bytes=16, clamp=1)
    w, verifier = transition.Writer(p), transition.Verifier(p)
    for row in range(255):
        slot = row if row < 12 else row % 12
        proof = w.append_proven(slot)
        assert verifier.advance(slot, proof)
    before = (w.snapshot(), dict(w.work), len(w.headers), len(w.chunks), len(w.directories))
    for slot in (0, True, -1, 256):
        rejected(lambda: w.append_proven(slot))
        assert before == (w.snapshot(), dict(w.work), len(w.headers), len(w.chunks), len(w.directories))
        counts['preflight_rejections'] += 1
    for clamp in (-1, 2, True):
        rejected(lambda: replace(p, clamp=clamp))
        counts['profile_rejections'] += 1
    rejected(lambda: cached.valid_profile(replace(p, pack=8, threshold=16), 0))
    counts['legacy_cache_policy_rejections'] += 1
    old = replace(p, clamp=0)
    fields = (old.bits, old.digit_bits, old.pack, old.threshold, old.digest_bytes)
    assert old.context == sha256(b'ats/fifo-profile/v1\0'+str(fields).encode()).digest()
    assert p.context != old.context
    writer = transition.Writer(old)
    for slot in (0, 1, 0, 1, 0):
        proof = writer.append_proven(slot)
    snapshot = writer.snapshot()
    packet = fifo.prove_batch(snapshot, (0,))
    # Authenticate the same oversized body under the new domain: the local
    # length grammar must still reject it even though its digest matches.
    malformed = replace(snapshot.pin, profile=p, root=p.digest(snapshot.root.body))
    rejected(lambda: fifo.verify_batch(malformed, (0,), packet))
    oversized = writer.append_proven(0)
    rejected(lambda: transition.compute(malformed, 0, oversized.frames))
    counts['authenticated_local_capacity_rejections'] += 2
    checker = transition.Verifier(p)
    proof = transition.Writer(old).append_proven(0)
    previous.reject(checker, 0, proof, counts, 'cross_policy_update_rejections')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('Assertions required; run without -O.')
    counts = Counter()
    small = fifo.Profile(bits=12, digit_bits=1, pack=1, threshold=9, digest_bytes=16, clamp=1)
    for assignments in previous.sequences(6):
        previous.exercise(small, assignments, counts, False)
        counts['exhaustive_sequences'] += 1
    profiles = [fifo.Profile(bits=16, digit_bits=1, pack=2, threshold=65, clamp=1),
                fifo.Profile(bits=16, digit_bits=2, pack=3, threshold=97, clamp=1),
                fifo.Profile(bits=18, digit_bits=3, pack=2, threshold=193, clamp=1)]
    results = [exercise(p, counts) for p in profiles]
    for p in profiles:
        previous.exercise(p, list(range(37))+[0]*280+[1]*140, counts, True)
    guards(counts)
    result = dict(status='passed', counts=dict(counts), profiles=results,
                  theory_before_code=True, timing_run=False, claims_complete_sota=False)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True)+'\n')
    print(json.dumps(dict(status=result['status'], counts=result['counts']), sort_keys=True))


if __name__ == '__main__':
    main()
