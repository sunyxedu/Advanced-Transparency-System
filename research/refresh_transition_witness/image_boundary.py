#!/usr/bin/env python3
"""Expose the allocated-empty-node condition for an image audit adapter.

The naively pruned clone is deliberately not a legal state of the original
controller. This diagnostic is not a hash attack or a streaming verifier.
"""

import argparse
from copy import deepcopy
import importlib
import json
from pathlib import Path
from random import Random
import sys

sys.dont_write_bytecode = True
import transition as T


def image_root(profile, node, lo, span):
    if node is None or not node.count:
        return T.digest('empty', profile, lo, span)
    if span == 1:
        return T.digest('leaf', profile, lo, node.count, node.last)
    components = []
    for j, lane in enumerate(node.lanes):
        child_lo, child_span = lo + j * span // 2, span // 2
        child = lane['child']
        count = 0 if child is None else child.count
        assert lane['received'] == lane['forwarded'] == count
        assert not lane['time'] and not lane['ordered']
        components.append((count, count, 0,
            T.array_root([], ('buffer', profile, child_lo, child_span)),
            image_root(profile, child, child_lo, child_span), 0, '', ''))
    assert sum(c[0] for c in components) == node.count
    directory = T.array_root(components, ('directory', profile, lo, span))
    return T.digest('node', profile, lo, span, node.count, directory)


def check_shape(node, lo, span, boundary):
    if lo >= boundary:
        assert node is None
        return 0
    assert node is not None and (node.lo, node.span) == (lo, span)
    zeros = int(node.count == 0)
    if span > 1:
        for j, lane in enumerate(node.lanes):
            zeros += check_shape(lane['child'], lo + j * span // 2, span // 2, boundary)
    return zeros


def prune_empty(node):
    if node is None or not node.count:
        return None
    for lane in node.lanes:
        lane['child'] = prune_empty(lane['child'])
    return node


def zero_captures(node, epoch):
    if node is None or getattr(node, '_union_epoch', None) != epoch:
        return []
    out = [(node.lo, node.span)] if node.count == 0 else []
    for lane in node.lanes:
        out.extend(zero_captures(lane['child'], epoch))
    return out


def execute(B, original, old_root, rows, seed, prune):
    coins = B.Coins('image-boundary-probe', True, B.D, Random(seed))
    engine = B.Engine(original.profile, None, coins)
    engine.node = deepcopy(original.node)
    if prune:
        engine.node = prune_empty(engine.node)
    engine.n = engine.k = engine.fresh_start = rows
    engine.base = (-2, old_root)
    engine.fresh_desc = engine.top_desc(rows, rows, [])
    assert image_root(engine.profile, engine.node, 0, engine.capacity) == old_root
    for row in range(rows, rows + engine.b):
        engine.append(0, row)
    result, _ = B.finish(engine.job)
    return dict(root=result[1], seeds_read=engine._seed_cursor,
                continued_edges=engine.walk_steps,
                captured_zero_nodes=zero_captures(engine.node, engine.fresh_start),
                tape=engine._batch_tape)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(args.reference.resolve()))
    B = importlib.import_module('random_index')
    options = dict(mode='mechanism', sigma=8, record_bits=256,
                   b=2, r=2, cap=40, encoding='hash')
    controller = B.Controller('image-boundary-controller', True, options, Random(9121))
    while not controller.replacements:
        controller.append(0)
    original, rows = controller.engine, controller.rows
    assert rows == 6 and controller.activated_scales == [4]
    assert original.k == rows and original.job is None
    allocated_zeros = check_shape(original.node, 0, original.capacity, rows)
    assert allocated_zeros > 0
    old_root = original.base[1]
    assert image_root(original.profile, original.node, 0, original.capacity) == old_root
    for seed in range(256):
        full = execute(B, original, old_root, rows, seed, False)
        pruned = execute(B, original, old_root, rows, seed, True)
        assert full['tape'] == pruned['tape']
        if full['root'] != pruned['root']:
            break
    else:
        raise AssertionError('no counterexample found')
    assert full['captured_zero_nodes'] and not pruned['captured_zero_nodes']
    assert full['seeds_read'] > pruned['seeds_read']
    result = dict(scope='actual prepared image versus an intentionally invalid pruned adapter',
                  profile=original.profile, rows=rows, allocation_boundary=rows,
                  allocated_zero_nodes=allocated_zeros, rng_fixture_seed=seed,
                  same_old_root=old_root, same_tape=full.pop('tape'),
                  full=full, naive_pruned={k: v for k, v in pruned.items() if k != 'tape'},
                  original_controller_flaw=False, hash_binding_attack=False,
                  streaming_virtual_empty_adapter_implemented=False)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({k: v for k, v in result.items() if k != 'same_tape'}, sort_keys=True))


if __name__ == '__main__':
    main()
