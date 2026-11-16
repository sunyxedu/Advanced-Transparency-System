#!/usr/bin/env python3
"""Literal current-map roots, sparse allocation and private-root transactions."""

import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256, shake_256
import json
from pathlib import Path
import random

import current_row_shards as shards


def image(auditor):
    return auditor.rows, auditor.slots, tuple(auditor.roots)


def literal_roots(profile, values):
    """Rebuild the current vector, without provider nodes or path verification."""
    def hash_body(body):
        return shake_256(profile.context+body).digest(profile.digest_bytes)

    def subtree(lo, level):
        if lo >= len(values):
            return profile.empty[level]
        if level == 0:
            ordinal, payload = values[lo]
            width = (profile.bits+7)//8
            return hash_body(b'V'+lo.to_bytes(width, 'big')+ordinal.to_bytes(width, 'big')+
                             len(payload).to_bytes(8, 'big')+payload)
        left = subtree(lo, level-1)
        right = subtree(lo+(1 << (level-1)), level-1)
        return hash_body(b'N'+bytes((level,))+left+right)

    return tuple(subtree(lo, profile.cut) for lo in range(0, len(values), profile.capacity))


def reject(auditor, slot, payload, path, counts, name, **kwargs):
    before = image(auditor)
    assert not auditor.advance(slot, payload, path, **kwargs), name
    assert image(auditor) == before, name
    counts[name] += 1


def exercise(cut, digest_bytes, counts):
    profile = shards.Profile(sha256(b'independent canonical rows').digest(), cut, 16, digest_bytes)
    writer, checked, clean = shards.Provider(profile), shards.Auditor(profile), shards.Auditor(profile)
    values, packets = [], []
    rng = random.Random(160011+cut)
    largest_root_count = 0
    for ordinal in range(600):
        slot = len(values) if ordinal < 32 or ordinal % 67 == 0 else rng.randrange(min(len(values), 5))
        payload = bytes((ordinal % 251,))*((ordinal*17) % 99)
        unaffected = next((s for s in range(len(values)) if s >> cut != slot >> cut), None)
        saved = None if unaffected is None else writer.open(unaffected)
        path = writer.assign(slot, payload)
        if ordinal < 12 or ordinal % 23 == 0:
            variants = (
                replace(path, profile=b'\xff'*32),
                replace(path, slot=True),
                replace(path, old=b'\xff'*digest_bytes),
                replace(path, siblings=path.siblings+(profile.empty[0],)),
                replace(path, siblings=list(path.siblings)))
            for bad in variants:
                reject(checked, slot, payload, bad, counts, 'malformed_assignment_rejections')
            if path.siblings:
                reject(checked, slot, payload, replace(path, siblings=path.siblings[:-1]),
                       counts, 'missing_sibling_rejections')
            reject(checked, slot, payload, path, counts, 'one_root_commit_rollbacks', fail_after_root=True)
            before = image(checked)
            plan = checked.prepare(slot, payload, path)
            checked.commit(plan)
            checked.rollback(plan)
            assert image(checked) == before
            counts['committed_plan_undo_checks'] += 1
        assert checked.advance(slot, payload, path) and clean.advance(slot, payload, path)
        if slot == len(values):
            values.append((ordinal, payload))
        else:
            values[slot] = ordinal, payload
        assert image(checked) == image(clean)
        assert tuple(checked.roots) == tuple(root.digest for root in writer.roots) == literal_roots(profile, values)
        writer.accounting()
        checked.accounting()
        largest_root_count = max(largest_root_count, len(checked.roots))
        packets.append((slot, payload, path))
        counts['independent_current_root_states'] += 1
        reject(checked, slot, payload, path, counts, 'stale_target_path_rejections')
        if saved is not None:
            assert checked.read(saved) == saved.payload
            counts['unchanged_other_shard_proof_reuses'] += 1
        keys = range(len(values)) if ordinal % 37 == 0 else sorted({0, slot, len(values)-1})
        for key in keys:
            opening = writer.open(key)
            assert (opening.ordinal, checked.read(opening)) == values[key]
            assert len(opening.siblings) == cut
            counts['current_row_reads'] += 1
            before = image(checked)
            bad = (replace(opening, ordinal=opening.ordinal+1),
                   replace(opening, payload=opening.payload+b'x'),
                   replace(opening, slot=True), replace(opening, profile=b'\xff'*32))
            for altered in bad:
                assert checked.read(altered) is None and image(checked) == before
                counts['wrong_row_read_rejections'] += 1
        assert clean.work['hash_calls'] == (ordinal+1)*(2*cut+1)
        assert writer.work['hash_calls'] == (ordinal+1)*(cut+1)
    state = checked.accounting()
    archive = writer.accounting()
    assert largest_root_count == (len(values)+profile.capacity-1)//profile.capacity
    writer = checked = None
    replay = shards.Auditor(profile)
    for slot, payload, path in packets:
        assert replay.advance(slot, payload, path)
        counts['provider_removed_update_replays'] += 1
    assert image(replay) == image(clean)
    counts['exact_hash_and_root_space_ledgers'] += 1
    return dict(cut=cut, digest_bytes=digest_bytes, assignments=len(packets),
                slots=len(values), provider=archive, auditor=state,
                provider_hash_calls=clean.rows*(cut+1), auditor_hash_calls=clean.work['hash_calls'])


def boundary_checks(counts):
    profile = shards.Profile(sha256(b'counter limits').digest(), 2, 3)
    writer, auditor = shards.Provider(profile), shards.Auditor(profile)
    assert auditor.read(shards.Opening(profile.context, 0, 0, b'x', ())) is None
    for row in range(profile.limit):
        path = writer.assign(row, b'x')
        plan = auditor.prepare(row, b'x', path)
        auditor.commit(plan)
        before = image(auditor)
        try:
            auditor.commit(plan)
        except AssertionError:
            pass
        else:
            raise AssertionError('committed a stale local prepared plan twice')
        assert image(auditor) == before
        counts['stale_prepared_plan_rejections'] += 1
    reject(auditor, 0, b'overflow', path, counts, 'row_limit_rejections')
    foreign = shards.Auditor(profile)
    try:
        foreign.commit(plan)
    except AssertionError:
        pass
    else:
        raise AssertionError('committed another role\'s plan')
    assert foreign.rows == foreign.slots == 0 and not foreign.roots
    counts['foreign_local_plan_rejections'] += 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('Assertions are part of this diagnostic; run without -O.')
    counts = Counter()
    profiles = [exercise(cut, width, counts) for cut, width in ((0, 16), (1, 32), (3, 32), (8, 64), (16, 32))]
    boundary_checks(counts)
    result = dict(status='passed', counts=dict(counts), profiles=profiles,
                  current_roots_only=True, public_history_authentication=False,
                  no_full_root_array_copy=True, native_durability_implemented=False,
                  claims_complete_sota=False, claims_novelty=False, timing_run=False)
    output = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(output)
    print(output, end='')


if __name__ == '__main__':
    main()
