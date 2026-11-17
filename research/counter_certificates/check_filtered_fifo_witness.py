#!/usr/bin/env python3
"""Check the finite entropy inequality and cold reads under authenticated filters."""

import argparse
from collections import Counter
from dataclasses import replace
from itertools import combinations, product
import json
from math import comb, isqrt, prod
from pathlib import Path
from random import Random

import check_selective_raw as raw
from cold_fifo_witness import Geometry, SourceTrace
import fifo_buffer_archive as fifo
from filtered_fifo_witness import Screen, Tree, prove, verify


def entropy_checks(counts):
    # For each possible encoder, a state's smallest one-sided 'maybe' set
    # is the union of all inputs with that encoding. Extra positives can
    # only increase the right side of the exponentiated inequality.
    for size, weight, alphabet in ((4, 2, 2), (4, 2, 3), (5, 1, 3), (5, 4, 2)):
        inputs = [sum(1 << i for i in group) for group in combinations(range(size), weight)]
        number = comb(size, weight)
        assert number == len(inputs)
        left = (number**(weight+1) * weight**weight * (size-weight)**(size-weight))**size
        for encoding in product(range(alphabet), repeat=number):
            states = [0] * alphabet
            for code, items in zip(encoding, inputs):
                states[code] |= items
            maybe = [sum((states[code] >> i) & 1 for code in encoding) for i in range(size)]
            right = (len(set(encoding)) * size**size)**size * prod(maybe)**weight
            assert left <= right
            counts['exhaustive_finite_encoders'] += 1


def prepare(geometry, levels, prefill, targets):
    """Empty each node and load exactly its prescribed keys, deepest first."""
    start, degree, q = geometry.key, geometry.degree, geometry.batch
    spans = {level: degree**level for level in levels}
    totals = Counter()

    def observe(slots):
        for level, span in spans.items():
            totals[level] += sum(start <= key < start + span for key in slots)

    def emit(batches):
        for batch in batches:
            assert len(set(batch)) == len(batch) == q
            observe(batch)
            yield batch

    def padded(slots, outside):
        for first in range(0, len(slots), q):
            payload = tuple(slots[first:first + q])
            yield payload + tuple(range(outside, outside + q - len(payload)))

    observe(prefill)
    yield from emit(geometry.drain(start))
    for level, span in spans.items():
        outside = start + span
        needed = -totals[level] % geometry.threshold
        filler = [start + span // degree + i % q for i in range(needed)]
        yield from emit(padded(filler, outside))
        yield from emit(geometry.drain(outside))
        assert totals[level] % geometry.threshold == 0
        yield from emit(padded(targets[level], outside))
        yield from emit(geometry.drain(outside))
        assert totals[level] % geometry.threshold == len(targets[level])


def choose_sets(screen, profile, geometry, levels, width, query, counts):
    start, weight = geometry.key, geometry.threshold // 2
    end = start + width
    chosen, used = {}, set()
    rng = Random(41722)
    for level in levels:
        if screen.kind == 'bounds':
            half = weight // 2
            chosen[level] = tuple(range(start, start + half)) + tuple(range(end - weight + half, end))
        else:
            for _ in range(10000):
                proposed = tuple(sorted(rng.sample(range(start, end), weight)))
                counts['public_subset_trials'] += 1
                if query in proposed or not used.isdisjoint(proposed):
                    continue
                summary = screen.encode(profile, start, level, proposed)
                if screen.maybe(profile, start, level, query, summary):
                    chosen[level] = proposed
                    used.update(proposed)
                    break
            else:
                raise AssertionError('finite sample did not find a false positive')
    return chosen


def reject(call, counts):
    try:
        call()
    except ValueError:
        counts['malformed_or_cross_profile_rejections'] += 1
    else:
        raise AssertionError('invalid filtered proof passed')


def exercise(geometry, screen, counts):
    original = raw.example_suite(threshold=2)
    original = raw.Suite(original.config, dict(original.source, word_bits=32, count_limit=1 << 20),
                         threshold=2)
    profile = fifo.Profile(24, geometry.degree.bit_length() - 1, 1, geometry.threshold, 32, 1)
    tree, trace = Tree(profile, screen), SourceTrace(original)
    minimum = max(isqrt(geometry.slots - 1) + 1, 4*geometry.batch, 2*geometry.threshold)
    levels = [j for j in geometry.levels if geometry.degree**(j - 1) >= minimum]
    width = geometry.degree**(levels[0] - 1)
    query = geometry.key + width // 2
    targets = choose_sets(screen, profile, geometry, levels, width, query, counts)
    probes = (tuple(range(geometry.key + width // 4, geometry.key + 3*width // 4))
              if screen.kind == 'bounds' else (query,))

    def append(batch):
        rows = trace.admit(batch, False)
        for slot, canonical in rows:
            assert canonical == tree.rows
            tree.append(slot)
        return [slot for slot, _ in rows]

    prefill = []
    for batch in geometry.introduce():
        prefill.extend(append(batch))
    for batch in prepare(geometry, levels, prefill, targets):
        append(batch)
    # Compare physical FIFO contents with the prescribed set at every fixed
    # level, including multiplicity, before using just a root and a proof.
    node = tree.root
    observed = set()
    while node.height:
        if node.height in targets:
            assert sorted(k for k, _ in node.pending) == sorted(targets[node.height])
            observed.add(node.height)
        side = (query - node.lo) // geometry.degree**(node.height - 1)
        node = node.children.get(side)
        if node is None:
            break
    assert observed == set(levels)

    saved = []
    lower = len(levels) * (geometry.threshold // 2)
    for i, batch in enumerate(geometry.sweep()):
        append(batch)
        snapshot = tree.snapshot()
        tested = probes if i == 0 else (probes[i % len(probes)],)
        for key in tested:
            path = prove(screen, snapshot, key)
            work = Counter()
            answer = verify(screen, snapshot.pin, key, path, work)
            assert answer == trace.replay.index.last[key]
            assert work['decoded_pairs'] >= lower
            for level in levels:
                frame = path[snapshot.pin.height - level]
                assert screen.maybe(profile, geometry.key, level, key, frame.summary)
                assert frame.chunks
            counts['authenticated_filtered_cold_queries'] += 1
            counts['required_positive_miss_levels'] += len(levels)
        # A working-slot hit can terminate in a buffer, or at a leaf.
        key = batch[-1]
        work = Counter()
        assert verify(screen, snapshot.pin, key, prove(screen, snapshot, key), work) == trace.replay.index.last[key]
        counts['working_slot_completeness_checks'] += 1
        if i in (0, 1):
            saved.append((snapshot, key, tuple(trace.replay.index.last)))
    tree.detach()
    for snapshot, key, old_rows in saved:
        path = prove(screen, snapshot, key)
        assert verify(screen, snapshot.pin, key, path, Counter()) == old_rows[key]
        counts['detached_old_root_checks'] += 1
        quiet = prove(screen, snapshot, query)
        depth = snapshot.pin.height - levels[0]
        frame = quiet[depth]
        corrupted = replace(frame, chunks=frame.chunks[1:])
        reject(lambda: verify(screen, snapshot.pin, query,
                              quiet[:depth] + (corrupted,) + quiet[depth+1:], Counter()), counts)
        flipped = bytes([frame.summary[0] ^ 1]) + frame.summary[1:]
        corrupted = replace(frame, summary=flipped)
        reject(lambda: verify(screen, snapshot.pin, query,
                              quiet[:depth] + (corrupted,) + quiet[depth+1:], Counter()), counts)
        other = Screen('bounds' if screen.kind == 'bloom' else 'bloom')
        reject(lambda: verify(other, snapshot.pin, query, quiet, Counter()), counts)
        # In this node the residual is known to be nonempty. A negative
        # decision must still traverse a bound child directory, with no
        # pending-chain bytes and no ability to substitute the hidden core.
        for probe in range(geometry.key, geometry.key + geometry.degree**levels[0]):
            path = prove(screen, snapshot, probe)
            if len(path) <= depth or screen.maybe(profile, geometry.key, levels[0],
                                                  probe, path[depth].summary):
                continue
            work = Counter()
            assert verify(screen, snapshot.pin, probe, path, work) == old_rows[probe]
            frame = path[depth]
            assert work['skipped_chains'] and not frame.chunks and len(frame.core) == profile.digest_bytes
            counts['authenticated_skips_of_nonempty_buffers'] += 1
            for bad in (replace(frame, chunks=(b'x',)), replace(frame, core=bytes(len(frame.core)))):
                reject(lambda: verify(screen, snapshot.pin, probe,
                                      path[:depth] + (bad,) + path[depth+1:], Counter()), counts)
            break
        else:
            raise AssertionError('fixture did not exercise a nonempty-buffer skip')
    return dict(filter=screen.kind, slots=geometry.slots, levels=levels, common_interval=width,
                distinct_protected_queries=len(probes), required_pairs_per_read=lower,
                sweep_publications=geometry.slots // (2*geometry.batch))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    assert __debug__
    counts = Counter()
    entropy_checks(counts)
    examples = [exercise(Geometry(1024, 2, 8, 4), Screen(kind), counts)
                for kind in ('bounds', 'bloom')]
    result = dict(passed=True, counts=dict(counts), examples=examples,
                  authenticated_filter_index=True, signed_filtered_source_fixture=False,
                  fixed_public_static_filters=True, timing_run=False, complete_sota_confirmed=False)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
