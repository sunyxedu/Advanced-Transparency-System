#!/usr/bin/env python3
"""Check provisional stream authentication against independent source images."""

import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import random

import cached_selective_index as index
from check_cached_selective_index import image, semantic
import selective_index_rebuild as rebuild


CONTEXT = sha256(b'selective-rebuild-stream-fixtures').digest()


def rejected(role, tokens, counts):
    before, work, provisional = semantic(role), Counter(), []
    try:
        provisional.extend(rebuild.current_image(role, iter(tokens), work))
    except (AssertionError, ValueError, TypeError):
        pass
    else:
        raise AssertionError('invalid stream accepted')
    assert semantic(role) == before
    assert all(value == 0 for key, value in work.items() if key.startswith('rebuild_live_'))
    counts['rejected_streams'] += 1
    counts['rejected_after_provisional_output'] += bool(provisional)


def fixture(b, t, cut, counts):
    p = index.Profile(CONTEXT, b, t, cut)
    writer, role = index.Writer(p), index.Auditor(p)
    expected, snapshots, rng = {}, 0, random.Random(701+b+13*t+cut)
    distinct = max(37, 3*p.block_size+3, 5*b*t+1)
    sequence = list(range(distinct))+list(reversed(range(distinct)))
    sequence += [rng.randrange(distinct) for _ in range(2*distinct)]
    schedule = {0, 1, 2, distinct//2, distinct, distinct+1, len(sequence)}
    for number in range(len(sequence)+1):
        if number in schedule:
            packets = tuple(rebuild.evidence(writer))  # Adversarial test fixture only.
            own = semantic(role)
            work = Counter()
            result = tuple(rebuild.current_image(role, iter(packets), work))
            assert result == tuple(sorted(expected.items()))
            assert dict(result) == image(writer) and semantic(role) == own
            assert work['rebuild_scanned_bottom_slots'] <= max(1, 2*role.slots)
            assert work['rebuild_merge_emits'] <= role.slots*role.pin.height
            assert work['rebuild_max_source_levels'] <= role.pin.height+1
            assert work['rebuild_max_source_hash_frames'] <= cut+1
            assert work['rebuild_complete_streams'] == 1
            counts['source_images'] += 1
            counts['derived_slots'] += len(result)
            counts['hash_calls'] += work['hash_calls']
            counts['hash_input_bytes'] += work['hash_input_bytes']
            snapshots += 1
            rejected(role, packets+(None,), counts)
            rejected(role, packets[:-1], counts)
            rejected(role, (), counts)
            for offset, item in enumerate(packets):
                variants = []
                if type(item) is rebuild.BlockStart:
                    variants += [replace(item, owner=item.owner+1), replace(item, owner=False),
                                 replace(item, lo=item.lo+1), replace(item, span=item.span*2),
                                 replace(item, pin=replace(item.pin, root=bytes(p.digest_bytes)))]
                elif offset % max(1, len(packets)//16) == 0 or offset == len(packets)-1:
                    variants += [False, -1, role.rows, (0,), None if item is not None else 0]
                for bad in variants:
                    rejected(role, packets[:offset]+(bad,)+packets[offset+1:], counts)
        if number < len(sequence):
            slot = sequence[number]
            packet = writer.append(slot)
            assert role.advance(slot, packet)
            expected[slot] = number
    return {'B': b, 't': t, 'cut': cut, 'rows': writer.rows, 'slots': writer.slots,
            'height': writer.pin.height, 'snapshots': snapshots}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    counts = Counter()
    profiles = [fixture(*p, counts) for p in ((2,1,1),(4,1,2),(4,2,2),(8,2,3),(4,2,5),(2,4,1))]
    assert counts['rejected_after_provisional_output'] > 0
    result = {'kind': 'exact streaming relation, not timing or security estimation',
              'profiles': profiles, 'counts': dict(counts), 'passed': True}
    text = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(text)
    print(text, end='')


if __name__ == '__main__':
    main()
