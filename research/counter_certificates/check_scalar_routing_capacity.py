"""Measure unavoidable scalar forwards of final distinct updates on a legal log."""

import argparse
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random

import check_selective_raw as raw
from check_compact_chronological_lanes import RoutedTrace
from cold_fifo_witness import SourceTrace
import compact_chronological_lanes as lanes
import paced_cached_index as wide


class Crossings:
    def __init__(self, targets, height):
        self.targets = targets
        self.levels = [set() for _ in range(height)]

    def observe(self, depth, pairs):
        crossed = self.levels[depth-1]
        for slot, row in pairs:
            if self.targets.get(slot) == row:
                assert slot not in crossed
                crossed.add(slot)

    def reconcile(self, stops, degree, bound):
        assert self.targets.keys() == stops.keys()
        observed, required = [], []
        intervals = 0
        for depth, crossed in enumerate(self.levels, 1):
            intervals = intervals*degree + 1
            capacity = bound*intervals
            assert crossed == {slot for slot, stop in stops.items() if stop >= depth}
            lower = max(0, len(stops)-capacity)
            assert len(crossed) >= lower
            observed.append(len(crossed))
            required.append(lower)
        assert sum(observed) == sum(stops.values())
        return dict(observed_per_depth=observed, minimum_per_depth=required,
                    terminal_histogram=dict(sorted(Counter(stops.values()).items())),
                    marked_transfers=sum(observed), proved_minimum=sum(required))


class WideWriter(wide.Writer):
    observer = None

    def receive(self, node, incoming, tx, supplied, fault, root=False):
        if self.observer is not None and not root:
            self.observer.observe(self.pin.height-node.level, incoming)
        return super().receive(node, incoming, tx, supplied, fault, root)


def compare(degree, bottom_height, height, pack, seed):
    bottom = degree**bottom_height
    slots = bottom*degree**height
    profile = wide.Profile(sha256(b'scalar-capacity').digest(), degree, pack, bottom.bit_length()-1)
    writer, auditor = WideWriter(profile), wide.Auditor(profile)
    source = SourceTrace(raw.example_suite(threshold=2))
    prefix = source.admit(range(2, slots), False)
    keys = list(range(2, slots))
    Random(seed).shuffle(keys)
    changes = source.admit(keys, False)
    assert [key for key, _ in changes] == [k for x in keys for k in (1, x)]
    targets = dict(changes[1::2])
    assert len(targets) == slots-2
    observed = Crossings(targets, height)

    class WatchedLane(lanes.Buffer):
        def receive(self, pairs):
            result = super().receive(pairs)
            if result is not None:
                observed.observe(height - (self.core.owner >> 32) + 1, result[1])
            return result

    fifo = RoutedTrace(degree, bottom_height, pack, buffer_type=WatchedLane)

    def execute(rows):
        for slot, row in rows:
            assert writer.rows == fifo.rows == row
            assert auditor.advance(slot, writer.append(slot))
            fifo.assignment(slot, row, False)

    execute(prefix)
    assert writer.slots == fifo.slots == slots and writer.pin.height == fifo.height == height
    assert all(not level for level in observed.levels)
    writer.observer = Crossings(targets, height)
    execute(changes)
    pin = writer.pin
    assert pin.height == height and pin.rows == len(prefix)+2*len(targets)
    # Drop live private wide helpers. The verified proof decides the stopping depth.
    writer.retention.install(pin)
    historical = writer.detach()
    stops, fifo_stops = {}, {}
    for slot, row in targets.items():
        proof = historical.prove(pin, slot)
        assert wide.verify(profile, pin, slot, proof) == (True, row)
        stops[slot] = height if proof.leaf is not None else len(proof.steps)-1
        for depth in range(height):
            level = height - depth
            span = bottom*degree**level
            snap = fifo.pins.get((slot//span*span, level))
            if snap is not None:
                value = lanes.verify(fifo.archive.p, snap.root, slot, fifo.archive.open(snap, slot))
                if value is not None:
                    assert value == row
                    fifo_stops[slot] = depth
                    break
        else:
            assert fifo.bottom_values[slot] == row
            fifo_stops[slot] = height
    a = writer.observer.reconcile(stops, degree, 2*degree*pack)
    b = observed.reconcile(fifo_stops, degree, degree*pack-1)
    if bottom >= 16*pack:
        assert min(a['minimum_per_depth']) >= slots//2
    return dict(degree=degree, bottom_span=bottom, height=height, pack=pack, slots=slots, seed=seed,
                raw_records=2*(slots-2), canonical_rows=len(prefix)+len(changes), marked_keys=len(targets),
                independently_verified_wide_updates=len(prefix)+len(changes), wide=a, chronological=b)


def nonuniform(counts):
    for size in range(2, 8):
        for parents in product(*(range(i) for i in range(1, size))):
            parents = (-1, *parents)
            degree = max(2, max(Counter(parents).values()))
            depths = [0]
            for parent in parents[1:]:
                depths.append(depths[parent]+1)
            caps = [1+(i % 3 == 0) for i in range(size)]
            for load in (caps, [cap-(i % 2) for i, cap in enumerate(caps)]):
                marked = sum(load)
                moved = 0
                for node, records in enumerate(load):
                    ancestor = node
                    while parents[ancestor] != -1:
                        moved += records
                        ancestor = parents[ancestor]
                total = generic = 0
                for depth in range(max(depths)+1):
                    capacity = sum(cap for cap, where in zip(caps, depths) if where <= depth)
                    tree_envelope = max(caps)*(degree**(depth+1)-1)//(degree-1)
                    assert capacity <= tree_envelope
                    total += max(0, marked-capacity)
                    generic += max(0, marked-tree_envelope)
                assert generic <= total <= moved
                counts['nonuniform_capacity_checks'] += 1
                # One new root, with zero final marks of its own, deepens every
                # existing mark at once. Each old exact depth cut shifts down by one.
                grafted = sum(max(0, marked-sum(cap for cap, d in zip(caps, depths)
                                                if d+1 <= depth)) for depth in range(max(depths)+2))
                assert grafted == marked+total <= marked+moved
                if moved < grafted:
                    counts['grafts_requiring_depth_credit'] += 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--json', type=Path)
    args = parser.parse_args()
    counts = Counter()
    nonuniform(counts)
    profiles = [compare(*case) for case in ((2, 4, 3, 1, 11), (2, 5, 2, 2, 5),
                                             (4, 2, 2, 1, 371), (4, 2, 2, 2, 73))]
    assert counts['grafts_requiring_depth_credit'] and all(p['wide']['proved_minimum'] > 0 for p in profiles)
    result = dict(passed=True, profiles=profiles, counts=dict(counts), fixture_uses_mixed_widths=True,
                  scalar_routing_model=True, general_log_optimality=False, timing_run=False,
                  complete_sota_confirmed=False)
    output = json.dumps(result, indent=2, sort_keys=True)
    if args.json:
        args.json.write_text(output+'\n')
    print(output)


if __name__ == '__main__':
    main()
