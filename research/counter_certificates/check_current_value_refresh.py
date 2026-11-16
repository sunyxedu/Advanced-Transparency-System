#!/usr/bin/env python3
"""Exhaustive round placement and detached bounded-prefix copy proofs."""

import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256, shake_256
import json
from pathlib import Path

import current_value_refresh as refresh
from linear_belt import Work


def sequences(length, prefix=(0,)):
    if len(prefix) == length:
        yield prefix
    else:
        for slot in range(max(prefix)+2):
            yield from sequences(length, prefix+(slot,))


def exhaustive(counts):
    p = refresh.Profile(sha256(b'exhaustive-current-rounds').digest(), 16)
    for sequence in sequences(8):
        latest, blocks = [], []
        for ordinal, slot in enumerate(sequence):
            if not blocks or len(blocks[-1][2]) == 2*blocks[-1][1]:
                blocks.append((ordinal, max(1, len(latest)), []))
            start, capacity, copies = blocks[-1]
            target = len(copies)//2
            old = (0, 0) if ordinal == 0 else (target, latest[target])
            copies.extend((old, (slot, ordinal)))
            if slot == len(latest):
                latest.append(ordinal)
            else:
                latest[slot] = ordinal
            current = refresh.Round(start, capacity, len(copies)//2, b'\0'*32)
            previous = None if len(blocks) == 1 else refresh.Round(
                blocks[-2][0], blocks[-2][1], len(blocks[-2][2])//2, b'\0'*32)
            pin = refresh.Snapshot(p.context, ordinal+1, len(latest), current, previous)
            for selected, latest_ordinal in enumerate(latest):
                part, position = refresh.selection(p, pin, selected, latest_ordinal)
                block = blocks[-1] if part.start == start else blocks[-2]
                assert block[0] == part.start and block[2][position] == (selected, latest_ordinal)
                assert 2*part.used <= 2*len(latest)
                counts['exhaustive_latest_copy_selections'] += 1
                if selected < current.used and current.start+selected == latest_ordinal:
                    assert position % 2 == 1
                    counts['same_write_refresh_uses_own_copy'] += 1
            counts['exhaustive_original_cuts'] += 1
        counts['exhaustive_stable_slot_traces'] += 1


def exercise(digest_bytes, counts):
    p = refresh.Profile(sha256(b'bounded-current-value-rounds').digest(), 24, digest_bytes)
    writer, auditor = refresh.Provider(p), refresh.Auditor(p)
    latest, cuts, maximum = [], [], Counter()
    for ordinal in range(1536):
        if ordinal < 64 or 64 <= ordinal < 768 and ordinal % 23 == 0:
            slot = len(latest)
        elif ordinal >= 768:
            slot = 1
        else:
            slot = (ordinal*37+11) % len(latest)
        value = shake_256(b'own-value'+slot.to_bytes(4, 'big')+ordinal.to_bytes(4, 'big')).digest(digest_bytes)
        target = refresh.scheduled_slot(p, writer.pin)
        old = value if ordinal == 0 else latest[target][1]
        before_rows = writer.pin.rows
        pin = writer.append(slot, value, old)
        assert auditor.append(slot, value, old) == pin
        assert pin.rows == before_rows+1
        if slot == len(latest):
            latest.append((ordinal, value))
        else:
            latest[slot] = ordinal, value
        cuts.append((pin, tuple(latest), slot))
        writer.accounting()
        auditor.accounting()
        counts['independent_round_commitments'] += 1
    allocation = writer.archive_accounting()
    assert auditor.manager.archive is None and not hasattr(auditor, 'blocks')
    writer.detach()
    for pin, values, changed in cuts:
        slots = range(pin.slots) if pin.rows % 97 == 0 else sorted({0, changed, pin.slots-1})
        for slot in slots:
            ordinal, value = values[slot]
            part, position = refresh.selection(p, pin, slot, ordinal)
            assert 2*part.used <= 2*pin.slots
            generation, verification = Work(), Work()
            proof = writer.prove(pin, slot, ordinal, generation)
            assert refresh.verify(p, pin, slot, ordinal, value, proof, verification)
            scale = (2*pin.slots).bit_length()
            assert len(proof.siblings) <= 2*scale+3
            for prefix, work in (('generation', generation), ('verification', verification)):
                accounting = work.accounting()
                assert accounting['metadata_steps'] <= 128*scale
                assert work.archive_reads+work.joins <= 32*scale
                for name, cost in accounting.items():
                    maximum[prefix+'_'+name] = max(maximum[prefix+'_'+name], cost)
            counts['detached_bounded_round_proofs'] += 1
            for bad in (replace(proof, position=position+1), replace(proof, start=part.start+1),
                        replace(proof, siblings=proof.siblings+(b'\xff'*32,)),
                        replace(proof, siblings=proof.siblings[:-1])):
                if bad == proof:
                    continue
                assert not refresh.verify(p, pin, slot, ordinal, value, bad)
                counts['wrong_copy_opening_rejections'] += 1
            altered_part = replace(part, root=b'\xff'*32)
            altered_pin = (replace(pin, current=altered_part) if part is pin.current
                           else replace(pin, previous=altered_part))
            assert not refresh.verify(p, altered_pin, slot, ordinal, value, proof)
            assert not refresh.verify(p, pin, slot, ordinal, bytes(x ^ 255 for x in value), proof)
            counts['wrong_copy_root_or_value_rejections'] += 2
            if pin.rows > 1000 and slot == 0:
                counts['cold_value_old_original_cuts'] += 1
    return dict(digest_bytes=digest_bytes, rows=writer.pin.rows, slots=writer.pin.slots,
                completed_rounds=writer.completed_rounds, original_cuts=len(cuts),
                archive=allocation, bounded_copy_query_maxima=dict(maximum),
                auditor=auditor.accounting())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit('Assertions are part of this diagnostic; run without -O.')
    counts = Counter()
    exhaustive(counts)
    profiles = [exercise(width, counts) for width in (16, 32, 64)]
    result = dict(status='passed', counts=dict(counts), profiles=profiles,
                  caller_must_authenticate_refresh_and_own_values=True,
                  source_composition_not_claimed=True, timing_run=False, claims_complete_sota=False)
    output = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(output)
    print(output, end='')


if __name__ == '__main__':
    main()
