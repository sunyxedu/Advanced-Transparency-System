#!/usr/bin/env python3
"""Current-cache FIFO reads, receive-plan costs and commit rollback checks."""

import argparse
from collections import Counter
from dataclasses import replace
import json
from pathlib import Path
import random

import cached_binary_fifo as cached
import fifo_buffer_archive as fifo
import fifo_transition as transition


def image(verifier):
    return (verifier.pin, verifier.accepted, tuple(sorted(
        (key, entry.root, entry.header, entry.pending, entry.children, tuple(sorted(entry.latest.items())))
        for key, entry in verifier.cache.items())))


def reject(verifier, slot, packet, counts, name, **kwargs):
    before = image(verifier)
    assert verifier.advance(slot, packet, **kwargs) is False
    assert image(verifier) == before
    counts[name] += 1


def exercise(profile, counts):
    cuts = (0, 1, 3, profile.bits+1)
    writers = [cached.Writer(profile, cut) for cut in cuts]
    verifiers = [cached.Verifier(profile, cut) for cut in cuts]
    clean = [cached.Verifier(profile, cut) for cut in cuts]
    plain = transition.Verifier(profile)
    values, packets, snapshots, histories = [], [[] for _ in cuts], [], []
    rng = random.Random(16112026+profile.pack)
    for step in range(640):
        slot = len(values) if step % 3 == 0 else (0 if step % 5 else rng.randrange(len(values)))
        common = None
        for i, (cut, writer, verifier, control) in enumerate(zip(cuts, writers, verifiers, clean)):
            packet = writer.append_proven(slot)
            if common is None:
                common = packet
                assert plain.advance(slot, packet)
            else:
                assert packet == common
            if step < 15 or step % 29 == 0 or packet.after.height > packet.before.height:
                reject(verifier, slot, replace(packet, after=replace(packet.after,
                    root=b'\xff'*profile.digest_bytes)), counts, 'false_pin_rejections')
                reject(verifier, True, packet, counts, 'bool_assignment_rejections')
                reject(verifier, slot, replace(packet, frames=packet.frames[:-1]),
                       counts, 'missing_receive_rejections')
                changes = []
                assert transition.compute(packet.before, slot, packet.frames, changes=changes) == packet.after
                planned = sum(change.level > cut for change in changes)
                for fault in range(1, planned+1):
                    reject(verifier, slot, packet, counts, 'cached_receive_commit_rollbacks', fail_after=fault)
                    if packet.after.height > packet.before.height:
                        counts['growth_commit_rollbacks'] += 1
                    if len(changes) > 1:
                        counts['flush_cascade_commit_rollbacks'] += 1
            assert verifier.advance(slot, packet) and control.advance(slot, packet)
            assert verifier.pin == writer.snapshot().pin == plain.pin
            assert image(verifier) == image(control)
            verifier.check_cache()
            packets[i].append((slot, packet))
            reject(verifier, slot, packet, counts, 'stale_update_rejections')
            counts['accepted_cached_updates'] += 1
        if slot == len(values):
            values.append(step)
        else:
            values[slot] = step
        snapshots.append(writers[0].snapshot())
        histories.append(tuple(values))
        requests = range(len(values)) if step % 37 == 0 else sorted({0, slot, len(values)-1})
        for writer, verifier in zip(writers, verifiers):
            for key in requests:
                row, proof = writer.read_current(key)
                assert row == values[key] == verifier.read(key, proof)
                assert len(proof.frames) <= 1+min(writer.height, writer.cut)
                counts['cached_current_reads'] += 1
                before = image(verifier)
                bad = replace(proof, frames=proof.frames+(fifo.Frame(None, None, ()),))
                assert verifier.read(key, bad) is None and image(verifier) == before
                assert verifier.read(True, proof) is None and verifier.read(len(values), proof) is None
                counts['bad_cached_read_rejections'] += 3
                if proof.frames:
                    head = proof.frames[0]
                    changed = replace(head, header=head.header[:-1]+bytes([head.header[-1] ^ 1]))
                    assert verifier.read(key, replace(proof, frames=(changed,)+proof.frames[1:])) is None
                    counts['changed_boundary_frame_rejections'] += 1
        counts['cut_independent_roots'] += 1
    space = []
    for cut, writer, verifier, saved in zip(cuts, writers, clean, packets):
        actual = writer.accounting()
        receives = writer.rows+actual.get('child_receives', 0)
        assert writer.cache_work['map_rebuilds'] <= receives
        assert writer.cache_work['map_rebuild_pairs'] <= profile.threshold*receives
        assert verifier.work['map_rebuilds'] <= receives
        assert verifier.work['map_rebuild_pairs'] <= profile.threshold*receives
        assert verifier.work['staged_pair_copies'] <= 2*profile.threshold*receives
        assert len(writer.maps) == len(verifier.cache)
        for key, mapping in writer.maps.items():
            assert mapping == verifier.cache[key].latest
        space.append(verifier.check_cache())
        writer.detach()
        replay = cached.Verifier(profile, cut)
        for key, packet in saved:
            assert replay.advance(key, packet)
            counts['detached_cache_replays'] += 1
        assert image(replay) == image(verifier)
        counts['charged_cache_map_ledgers'] += 1
    for snapshot, oracle in zip(snapshots[::7], histories[::7]):
        keys = tuple(sorted({0, len(oracle)//2, len(oracle)-1}))
        proof = fifo.prove_batch(snapshot, keys)
        assert fifo.verify_batch(snapshot.pin, keys, proof) == tuple(oracle[key] for key in keys)
        counts['detached_public_original_reads'] += len(keys)
    return dict(word_bits=profile.bits, digest_bytes=profile.digest_bytes,
                pack=profile.pack, threshold=profile.threshold, cuts=list(cuts),
                rows=len(histories), slots=len(values), current_cache=space)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('Assertions are part of this diagnostic; run without -O.')
    counts = Counter()
    profiles = [exercise(p, counts) for p in (
        fifo.Profile(bits=64, digit_bits=1, pack=2, threshold=4, digest_bytes=16),
        fifo.Profile(bits=16, digit_bits=1, pack=8, threshold=16, digest_bytes=16),
        fifo.Profile(bits=16, digit_bits=1, pack=16, threshold=33, digest_bytes=32))]
    assert counts['growth_commit_rollbacks'] and counts['flush_cascade_commit_rollbacks']
    result = dict(status='passed', counts=dict(counts), profiles=profiles,
                  current_cache_only=True, expected_dictionary_model_explicit=True,
                  cached_raw_comparator_implemented=False, claims_complete_sota=False,
                  claims_novelty=False, timing_run=False)
    output = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(output)
    print(output, end='')


if __name__ == '__main__':
    main()
