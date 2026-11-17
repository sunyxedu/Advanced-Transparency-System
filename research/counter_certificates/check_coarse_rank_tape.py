"""Compare original-cut proofs with uncompressed row scans after archive detach."""

from collections import Counter
from dataclasses import replace
from hashlib import sha256
import json
from random import Random

from coarse_rank_tape import Profile, Tape, read


def rejects(call):
    try:
        call()
    except (ValueError, AssertionError, TypeError, IndexError):
        return
    raise AssertionError('modified rank transcript accepted')


def replace_level(proof, i, step):
    return replace(proof, levels=proof.levels[:i]+(step,)+proof.levels[i+1:])


def check():
    totals = Counter()
    for width, bits, g, lanes, k in ((8, 2, 4, 2, 2), (9, 3, 8, 4, 1), (8, 2, 1, 1, 2)):
        rng = Random(875)
        profile = Profile(sha256(b'original cuts').digest(), width, bits, g, lanes, k)
        writer, auditor = Tape(profile), Tape(profile, retain=False)
        rows, pins = [], []
        empty = writer.pin()
        assert empty == auditor.pin()
        for i in range(195):
            d = writer.positions.slots
            slot = d if i % 3 == 0 else rng.choice([0, d-1, rng.randrange(d)])
            writer.append(slot)
            auditor.append(slot)
            pin = writer.pin()
            assert pin == auditor.pin()
            rows.append(slot)
            if i < 34 or i % 9 == 5 or i == 194:
                pins.append(pin)
        assert auditor.store is None and auditor.manager.archive is None
        assert all(not node.catalogs and not node.snapshots for level in auditor.levels for node in level)
        totals['unique_tape_receipts'] += writer.manager.count
        nodes = [node for level in writer.levels for node in level]
        for node in nodes:
            for height, entries in enumerate(node.catalogs):
                for _, cat in entries:
                    assert (cat.base is None) == (height > 0)
                    if height:
                        totals['stored_provenance_bits'] += cat.routes.size
        writer.detach()
        assert all(not node.tail and not node.runs for node in nodes)
        for pin in pins:
            totals['old_cuts'] += 1
            for slot in sorted({0, pin.slots//2, pin.slots-1}):
                latest = max(i for i in range(pin.rows) if rows[i] == slot)
                proof = writer.prove(pin, slot)
                assert read(profile, pin, slot, proof) == latest
                totals['verified_old_latest'] += 1
                if slot and totals['wrong_final_rank'] < 12:
                    bad = replace(proof, posting=writer.prove(pin, 0).posting)
                    rejects(lambda: read(profile, pin, slot, bad))
                    totals['wrong_final_rank'] += 1
                for i, step in enumerate(proof.levels):
                    if step.dense:
                        totals['verified_snapshots'] += 1
                        if totals['missing_snapshot'] < 9:
                            bad = replace_level(proof, i, replace(step, dense=None))
                            rejects(lambda: read(profile, pin, slot, bad))
                            totals['missing_snapshot'] += 1
                    if step.catalogs:
                        totals['verified_catalogs'] += len(step.catalogs)
                        if totals['omitted_catalog'] < 9:
                            bad = replace_level(proof, i, replace(step, catalogs=step.catalogs[1:]))
                            rejects(lambda: read(profile, pin, slot, bad))
                            totals['omitted_catalog'] += 1
                    if step.last_base and len(step.tail) and totals['stale_tail_row'] < 15:
                        # Genuine opening, correct prefix, but from a completed group.
                        pre = profile.prefix(slot, i)
                        old = writer.positions.ordinal(i, pre, 0)
                        genuine = writer.opening(pin, writer.posts[old])
                        bad = replace_level(proof, i, replace(step, tail=(genuine,)+step.tail[1:]))
                        rejects(lambda: read(profile, pin, slot, bad))
                        totals['stale_tail_row'] += 1
                    if len(step.tail) >= 2 and totals['repeated_or_missing_tail'] < 15:
                        for tail in (step.tail[:-1], (step.tail[0],)+step.tail[:-1]):
                            bad = replace_level(proof, i, replace(step, tail=tail))
                            rejects(lambda: read(profile, pin, slot, bad))
                        totals['repeated_or_missing_tail'] += 2
                if pin != pins[-1] and totals['future_transcript'] < 9:
                    future = writer.prove(pins[-1], slot)
                    rejects(lambda: read(profile, pin, slot, future))
                    totals['future_transcript'] += 1
        rejects(lambda: writer.append(0))
        rejects(lambda: writer.prove(empty, 0))
        rejects(lambda: writer.prove(pins[-1], pins[-1].slots))
    for kind in ('verified_snapshots','verified_catalogs','wrong_final_rank','missing_snapshot',
                 'omitted_catalog','stale_tail_row','repeated_or_missing_tail','future_transcript'):
        assert totals[kind] > 0
    return dict(**totals, timing_run=False)


if __name__ == '__main__':
    print(json.dumps(check(), indent=2))
