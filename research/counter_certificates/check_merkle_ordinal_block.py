#!/usr/bin/env python3
"""Exact array, old-root update and path-union checks; no timing claims."""

import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256
import itertools
import json
from pathlib import Path
import random

import merkle_ordinal_block as block


CONTEXT = sha256(b'ordinal-block-diagnostic').digest()


def literal_root(p, values):
    assert values and len(values) & (len(values)-1) == 0
    level, roots = 0, [p.leaf(v) for v in values]
    while len(roots) > 1:
        level += 1
        roots = [p.branch(level, roots[i], roots[i+1]) for i in range(0, len(roots), 2)]
    return block.Pin(level, roots[0])


def ancestors(height, positions):
    result = set()
    for position in positions:
        node = ((1 << height)+position)//2
        while node:
            result.add(node)
            node //= 2
    return result


def reject(p, before, height, updates, packet, counts, name='bad_updates'):
    work = Counter()
    assert not block.verify(p, before, height, updates, packet, work)
    counts[name] += 1


def tamper(p, before, height, updates, packet, counts):
    w = packet.witness
    zero = bytes(p.digest_bytes)
    variants = [
        replace(packet, before=replace(before, root=zero)),
        replace(packet, after=replace(packet.after, root=zero)),
        replace(packet, witness=replace(w, height=True)),
        replace(packet, witness=replace(w, positions=list(w.positions))),
        replace(packet, witness=replace(w, values=w.values[:-1])),
        replace(packet, witness=replace(w, values=(False,)+w.values[1:])),
        replace(packet, witness=replace(w, values=((0 if w.values[0] is None else w.values[0]+1),)+w.values[1:])),
        replace(packet, witness=replace(w, frontier=w.frontier+(zero,))),
        replace(packet, witness=replace(w, frontier=list(w.frontier))),
    ]
    if w.frontier:
        variants += [replace(packet, witness=replace(w, frontier=w.frontier[:-1])),
                     replace(packet, witness=replace(w, frontier=(zero,)+w.frontier[1:]))]
    if len(w.positions) > 1:
        variants += [replace(packet, witness=replace(w, positions=tuple(reversed(w.positions)))),
                     replace(packet, witness=replace(w, positions=(w.positions[0],)*len(w.positions)))]
    if w.positions[0] in (0, 1):
        variants.append(replace(packet, witness=replace(w, positions=(bool(w.positions[0]),)+w.positions[1:])))
    for bad in variants:
        reject(p, before, height, updates, bad, counts)
    reject(p, before, height, (), packet, counts)
    reject(p, before, height, updates+(updates[0],), packet, counts)
    reject(p, before, height, ((updates[0][0], updates[0][1]+1),)+updates[1:], packet, counts)
    reject(p, before, height, ((False, updates[0][1]),)+updates[1:], packet, counts)
    reject(p, packet.after, height, updates, packet, counts, 'stale_old_pin_rejections')
    foreign = block.Profile(sha256(b'foreign-context').digest(), p.height, p.bits, p.digest_bytes)
    reject(foreign, before, height, updates, packet, counts, 'foreign_context_rejections')


def exhaustive(counts):
    for height in range(4):
        p = block.Profile(CONTEXT, height)
        size = 1 << height
        fixtures = [[None]*size, list(range(size)), [3*i+7 for i in range(size)]]
        for old in fixtures:
            for amount in range(1, size+1):
                for selected in itertools.combinations(range(size), amount):
                    store = block.Store(p, height)
                    if old[0] is not None:
                        store.update(tuple(enumerate(old)))
                    before, previous = store.pin, store.work.copy()
                    assert before == literal_root(p, old)
                    changes = tuple((k, 1000+k) for k in reversed(selected))
                    packet = store.update(changes)
                    values = list(old)
                    for k, v in changes:
                        values[k] = v
                    assert store.pin == literal_root(p, values)
                    work = Counter()
                    assert block.verify(p, before, height, changes, packet, work)
                    internal = len(ancestors(height, selected))
                    assert store.work['allocated_branches']-previous['allocated_branches'] == internal
                    assert store.work['allocated_leaves']-previous['allocated_leaves'] == amount
                    assert len(packet.witness.frontier) == internal+1-amount
                    assert work['topology_nodes'] == 2*internal+1
                    assert work['hash_calls'] == 2*(internal+amount)
                    assert work['partition_steps'] <= amount*height
                    assert internal <= sum(min(1 << level, amount) for level in range(height))
                    counts['exhaustive_array_transitions'] += 1
                    counts['exact_path_union_ledgers'] += 1
                    if amount in (1, size):
                        tamper(p, before, height, changes, packet, counts)


def histories(counts):
    profiles = []
    for width in (16, 32, 64):
        for maximum in (0, 1, 4, 8):
            p = block.Profile(CONTEXT, maximum, digest_bytes=width)
            store, rng = block.Store(p), random.Random(579+width+maximum)
            values, old_values = [None], [[None]]
            for step in range(192):
                old_height = store.pin.height
                height = min(maximum, step//17)
                if height > old_height:
                    values.extend([None]*((1 << height)-len(values)))
                size = len(values)
                amount = rng.randint(1, min(16, size))
                selected = tuple(sorted(rng.sample(range(size), amount)))
                changes = tuple((k, 100+step*16+i) for i, k in enumerate(selected))
                before, prior = store.pin, store.work.copy()
                packet = store.update(changes, height)
                work = Counter()
                assert block.verify(p, before, height, changes, packet, work)
                internal = len(ancestors(height, selected))
                assert work['hash_calls'] == 2*(internal+amount)+height-old_height
                assert store.work['allocated_branches']-prior['allocated_branches'] == internal+height-old_height
                for k, v in changes:
                    values[k] = v
                assert store.pin == literal_root(p, values)
                old_values.append(list(values))
                counts['independent_history_transitions'] += 1
                counts['canonical_empty_growth_levels'] += height-old_height
                if step % 23 == 0:
                    tamper(p, before, height, changes, packet, counts)
            store.detach()
            assert store.tree is None
            seen = set()
            for version, (pin, node) in enumerate(store.versions):
                stack = [node]
                while stack:
                    part = stack.pop()
                    if part is None or id(part) in seen:
                        continue
                    seen.add(id(part))
                    stack.extend((part.left, part.right))
                for _ in range(3):
                    amount = rng.randint(1, min(12, len(old_values[version])))
                    positions = tuple(sorted(rng.sample(range(len(old_values[version])), amount)))
                    work, opened = Counter(), Counter()
                    witness = store.opening(version, positions, work)
                    ok, actual = block.read(p, pin, positions, witness, opened)
                    assert ok and actual == tuple(old_values[version][k] for k in positions)
                    internal = len(ancestors(pin.height, positions))
                    assert work['topology_nodes'] == opened['topology_nodes'] == 2*internal+1
                    assert opened['hash_calls'] == internal+amount
                    assert work['partition_steps'] <= amount*pin.height
                    counts['detached_original_version_reads'] += 1
                    bad = replace(witness, values=(False,)+witness.values[1:])
                    assert not block.read(p, pin, positions, bad)[0]
                    counts['bad_original_version_reads'] += 1
                    if version < len(store.versions)-1:
                        assert not block.read(p, store.pin, positions, witness)[0]
                        counts['old_proof_at_new_root_rejections'] += 1
            assert len(seen) <= store.work['allocated_nodes']
            assert store.work['allocated_nodes'] <= (maximum+1)*(192*16+1)
            profiles.append(dict(digest_bytes=width, maximum_height=maximum,
                                 versions=len(store.versions), reachable_retained_nodes=len(seen),
                                 work=dict(store.work)))
    return profiles


def limits(counts):
    p = block.Profile(CONTEXT, 3, bits=8)
    store = block.Store(p)
    for updates, height in [((), 0), (((0, 255),), 0), (((0, -1),), 0),
                            (((True, 1),), 0), (((0, 1), (0, 2)), 0),
                            (((2, 1),), 0), (((0, 1),), 4), (((0, 1),), True)]:
        before = store.pin, tuple(store.versions), store.work.copy()
        try:
            store.update(updates, height)
        except (AssertionError, TypeError, ValueError, OverflowError):
            pass
        else:
            raise AssertionError('invalid provider request accepted')
        assert (store.pin, tuple(store.versions), store.work) == before
        counts['bad_requests_preserve_state'] += 1
    packet = store.update(((7, 254),), 3)
    assert block.verify(p, packet.before, 3, ((7, 254),), packet)
    counts['finite_profile_boundary'] += 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    counts = Counter()
    exhaustive(counts)
    profiles = histories(counts)
    limits(counts)
    result = dict(status='passed', counts=dict(sorted(counts.items())), profiles=profiles,
                  timing_run=False, claims_complete_sota=False, claims_novelty=False,
                  upper_cached_replay_implemented=False, full_source_composition_implemented=False,
                  ordinary_merkle_relation_only=True)
    encoded = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(encoded)
    print(encoded, end='')


if __name__ == '__main__':
    main()
