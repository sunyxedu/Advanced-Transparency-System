"""Check the address entropy lemma on canonical openings of public, honestly constructed vectors."""

import argparse
import json
from math import comb
from pathlib import Path

from opening_information_transfer import Layout
from public_slot_openings import service


def cell_offsets(engine, left, choices, right):
    layout = Layout(0, engine.widths)
    locations = []
    for candidate in choices:
        endpoint, depth, start, end = layout.isolate(left, candidate, right)
        at = bits = 0
        for width in engine.widths:
            bits += width
            item = 32 if bits == layout.bits else 48
            if bits == depth:
                digit = (start // (end-start)) % (1 << width)
                locations.append((endpoint, at + digit * item, item))
                break
            at += (1 << width) * item
    return sorted(set(locations))


def check(engine):
    n = engine.size
    assert n >= 32
    checked = pairs = group_cells = 0
    for left, choices, right in ((1, [3, 5, 8, 12, 14], 16),
                                 (5, [7, 9, 11, 16, 19, 23], 27),
                                 (3, [4, 5, 6, 7], 13),
                                 (8, [9, 10, 12, 17, 20], 30)):
        offsets = cell_offsets(engine, left, choices, right)
        group_cells += sum(size == 48 for _, _, size in offsets)
        signatures = []
        for candidate in choices:
            # At either endpoint, the current vector may also contain unrelated changes.
            # These outside-window updates are kept fixed across the possible offsets.
            state = [1 + i % 3 for i in range(n)]
            state[candidate] += 1
            tapes = {}
            for query in (left, right):
                state[(query + 1) % n] += 1
                state[(query + 13) % n] += 1
                (root, tape), _ = engine.open(state, (query,))
                assert engine.read(root, tape, (query,)) == [state[query]]
                tapes[query] = tape
                checked += 1
            signatures.append(tuple(tapes[q][offset:offset+size] for q, offset, size in offsets))
        assert len(set(signatures)) == len(choices)
        pairs += comb(len(choices), 2)
    assert group_cells
    return dict(checked_endpoint_openings=checked, distinct_offset_pairs=pairs, local_group_cells=group_cells,
                srs_sha256=engine.fingerprint.hex())


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("binary", type=Path)
    p.add_argument("parameters", type=Path)
    p.add_argument("--expected-sha256", required=True)
    args = p.parse_args()
    with service(args.binary, args.parameters, bytes.fromhex(args.expected_sha256)) as checked:
        print(json.dumps(check(checked), indent=2))
