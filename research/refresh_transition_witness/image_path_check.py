#!/usr/bin/env python3
"""Independent literal-map and actual-reference checks for image paths."""

import argparse
from copy import deepcopy
import importlib
import json
from pathlib import Path
from random import Random
import sys
from types import SimpleNamespace

sys.dont_write_bytecode = True
import image_paths as P
import image_provider as G
import transition as T


def literal_map(context, values, lo, span):
    if lo >= len(values):
        return P.Ref(0, T.digest('slot-map-empty-v1', context, lo, span))
    if span == 1:
        row, count = values[lo]
        return P.Ref(count, T.digest('slot-map-leaf-v1', context, lo, count, row))
    left = literal_map(context, values, lo, span // 2)
    right = literal_map(context, values, lo + span // 2, span // 2)
    count = left.count + right.count
    return P.Ref(count, T.digest('slot-map-node-v1', context, lo, span, count,
                                [left.count, left.root], [right.count, right.root]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.reference.resolve()))
    B = importlib.import_module('random_index')
    counts = dict(slot_increments=0, authenticated_reads=0, actual_image_roots=0)
    cases = {}
    for pattern in ['new', 'hot', 'mixed']:
        context = 'image-path-' + pattern
        grammar, values = P.Grammar('slots', context), []
        tree, state, rng = G.Tree(grammar), P.SlotState.genesis(context), Random(53)
        for row in range(257):
            slot = (len(values) if pattern == 'new' or not values or
                    (pattern == 'mixed' and row % 3 == 0) else rng.randrange(len(values)))
            if slot == tree.capacity:
                tree.grow()
            proof = tree.proof(slot)
            new_state, old, new = P.increment(context, state, slot, proof)
            assert old == (None if slot == len(values) else values[slot])
            if slot == len(values):
                values.append((row, 1))
            else:
                values[slot] = (row, values[slot][1] + 1)
            assert new == values[slot]
            tree.put(slot, new)
            assert new_state.ref == tree.ref == literal_map(context, values, 0, tree.capacity)
            assert tree.nodes <= 2 * tree.capacity - 1
            counts['slot_increments'] += 1
            if row == 31 and pattern == 'mixed':
                def rejected(name, change):
                    bad = deepcopy(proof)
                    change(bad)
                    try:
                        P.increment(context, state, slot, bad)
                    except ValueError as error:
                        cases[name] = str(error)
                    else:
                        raise AssertionError(name)
                rejected('short_path', lambda p: p['siblings'].pop())
                rejected('extra_path', lambda p: p['siblings'].append([0, '0' * 64]))
                rejected('extra_field', lambda p: p.update(extra=0))
                rejected('boolean_count', lambda p: p['value'].__setitem__(1, True))
                rejected('future_row', lambda p: p['value'].__setitem__(0, row))
                rejected('valid_changed_leaf', lambda p: p['value'].__setitem__(0, p['value'][0] - 1))
                rejected('valid_changed_sibling', lambda p: p['siblings'][-1].__setitem__(1, '0' * 64))
                rejected('zero_count_positive_root', lambda p: p['siblings'][-1].__setitem__(0, 0))
                rejected('omitted_value', lambda p: p.__setitem__('value', None))
            state = new_state
            for read in {slot, 0, len(values) - 1, min(tree.capacity - 1, len(values))}:
                opened = P.open_path(grammar, tree.capacity, read, state.ref, state.rows, tree.proof(read))
                assert opened.value == (values[read] if read < len(values) else None)
                counts['authenticated_reads'] += 1

    for scale in [4, 8, 16, 32, 64]:
        for encoding in ['hash', 'exact']:
            options = dict(mode='mechanism', sigma=8, record_bits=256,
                           b=3, r=2, cap=40, encoding=encoding)
            profile = B.parameters(scale, options)
            for pattern in ['empty', 'hot', 'new', 'mixed']:
                context = f'path-image-{scale}-{encoding}-{pattern}'
                values = []
                rows = 0 if pattern == 'empty' else 3 * scale // 2
                for row in range(rows):
                    slot = len(values) if not values or pattern == 'new' or (pattern == 'mixed' and row % 3 == 0) else row % len(values)
                    if slot == len(values):
                        values.append((row, 1))
                    else:
                        values[slot] = (row, values[slot][1] + 1)
                grammar = P.Grammar('image', profile)
                tree, ref = G.Tree(grammar, 1 << profile[2]), grammar.empty(0, 1 << profile[2])
                for slot in reversed(range(len(values))):
                    opened = P.open_path(grammar, tree.capacity, slot, ref, rows, tree.proof(slot))
                    assert opened.value is None
                    ref = opened.rebuild(grammar, slot, values[slot])
                    tree.put(slot, values[slot])
                    assert tree.ref == ref
                owner = SimpleNamespace(provider=True, a=options, values=values, rows=rows,
                                        archive=[], coins=B.Coins(context, True, B.D, Random(12)))
                image = B.Image(owner, scale, [[None, False] for _ in range(3 * scale // 2)])
                B.finish(image.worker)
                assert ref.count == rows and ref.root == image.engine._image_root
                counts['actual_image_roots'] += 1
    assert len(cases) == 9
    result = dict(**counts, negative_cases=cases, timing_claim=False,
                  raw_key_derivation_executed=False, copy_cursor_executed=False)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
