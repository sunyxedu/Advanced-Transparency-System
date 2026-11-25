"""Maximize a finite gate block's exposure over independent shapes at all other dates."""

import argparse
import json
from collections import defaultdict
from functools import cache
from pathlib import Path

from check_rotating_native_bands import last_write
from rotating_native_bands import Node, bit_reversal, candidates, leaf_digest
from weighted_group_dictionary import branch


@cache
def layouts(start, end):
    if end == start + 1:
        return (start,)
    return tuple((left, right)
                 for split in range(start + 1, end)
                 for left in layouts(start, split)
                 for right in layouts(split, end))


def exposure(width=8, gates=2):
    order = {key: i for i, key in enumerate(bit_reversal(width))}
    choices = layouts(0, width)
    target_date = 2 * width
    base = set()
    calendars = []
    for date in range(width, 3 * width + 1):
        @cache
        def materialize(shape):
            if isinstance(shape, int):
                version = last_write(date, order[shape], width)
                return Node(shape, shape + 1, leaf_digest(shape, version))
            left, right = (materialize(child) for child in shape)
            digest = branch(left.size, left.digest, right.size, right.digest)
            return Node(left.start, right.end, digest, left, right)

        masks = defaultdict(dict)
        for number, shape in enumerate(choices):
            root = materialize(shape)
            for key in range(width):
                for block in candidates(root, [key], gates):
                    addresses = tuple(n.digest for n in block)
                    if date == target_date:
                        base.add(addresses)
                    for digest in addresses:
                        by_shape = masks[digest]
                        by_shape[number] = by_shape.get(number, 0) | (1 << key)
        if date != target_date:
            calendars.append(masks)
        materialize.cache_clear()

    maximum = 0
    same_shape_best = 0
    helped = 0
    largest_gain = 0
    aggregate = 0
    witness = []
    for block in sorted(base):
        total = 0
        per_shape = [0] * len(choices)
        selection = []
        for masks in calendars:
            merged = defaultdict(int)
            for digest in block:
                for shape, mask in masks.get(digest, {}).items():
                    merged[shape] |= mask
            best = 0
            chosen = 0
            for shape, mask in merged.items():
                affected = mask.bit_count()
                per_shape[shape] += affected
                if affected > best:
                    best, chosen = affected, shape
            total += best
            selection.append((chosen, best))
        fixed = max(per_shape)
        assert fixed <= total
        helped += fixed < total
        largest_gain = max(largest_gain, total - fixed)
        same_shape_best = max(same_shape_best, fixed)
        aggregate += total
        if total > maximum:
            maximum = total
            witness = [digest.hex() for digest in block], selection
    assert choices and base and 0 < maximum < width * len(calendars)
    return dict(width=width, gates=gates, layouts=len(choices), dates=len(calendars) + 1,
                distinct_middle_blocks=len(base), max_colliding_key_dates=maximum,
                colliding_key_dates_fixed_other_shape=same_shape_best,
                middle_blocks_helped_by_changing_shape=helped,
                largest_adaptive_gain_in_key_dates=largest_gain,
                expected_colliding_dates_uniform_key=maximum / width,
                mean_over_middle_blocks=aggregate / (len(base) * width),
                maximizing_block_and_shapes=witness)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    results = [exposure(gates=gates) for gates in (2, 3)]
    data = json.dumps(results, indent=2) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(data)
    print(data, end="")


if __name__ == "__main__":
    main()
