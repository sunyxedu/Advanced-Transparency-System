"""Trace immutable full-slot temporal catalogs on the same admitted source rows."""

from collections import Counter, defaultdict
from hashlib import sha256
import json
from random import Random

import check_selective_raw as raw
from coarse_rank_tape import Profile, Tape, read
from cold_fifo_witness import SourceTrace
import temporal_slot_forest as temporal


class ObservedForest(temporal.Forest):
    def __init__(self, profile, offset):
        super().__init__(profile)
        self.offset = offset
        self.layers = defaultdict(dict)

    def create(self, start, stop, begin, end, pairs):
        run = super().create(start, stop, begin, end, pairs)
        if start >= self.offset:
            layer = self.layers[stop-start]
            for slot, ordinal in run.pairs:
                if slot > 2:
                    assert slot not in layer
                    layer[slot] = ordinal
        return run


def compare(fanout, height, batch):
    epochs = fanout**height
    keys = list(range(3, 3+epochs*batch))
    profile = sha256(b'full-slot temporal catalogs').digest()
    forest = ObservedForest(temporal.Profile(profile, fanout, 16), epochs)
    rank = Tape(Profile(profile, 16, 3, 8, 2, 2))
    source = SourceTrace(raw.example_suite(threshold=2))
    latest, checked = {}, Counter()
    def publish(keys):
        admitted = source.admit(keys, False)
        dirty = {}
        for slot, ordinal in admitted:
            assert ordinal == rank.positions.rows
            rank.append(slot)
            dirty[slot] = latest[slot] = ordinal
        return forest.publish(tuple(sorted(dirty.items())), rank.positions.rows, rank.positions.slots)
    for start in range(0, len(keys), batch):
        group = keys[start:start+batch]
        publish(([2] if start == 0 else [])+group)
    before = rank.positions.rows
    Random(71).shuffle(keys)
    for e in range(epochs):
        snap = publish(keys[e*batch:(e+1)*batch])
        if e == epochs-2:
            path = temporal.prove(snap, 2)
            assert len(path.maps) == len(path.frontier) == 1+(fanout-1)*height
            assert temporal.read(forest.p, snap.pin, 2, path) == latest[2]
            prior, expected_cold = rank.pin(), latest[2]
        checked['distinct_overwrites'] += batch
    final = rank.pin()
    assert final.rows-before == 2*len(keys)
    assert set(forest.layers) == {fanout**h for h in range(height+1)}
    expected = {key:latest[key] for key in keys}
    for layer in forest.layers.values():
        assert layer == expected
    rank.detach()
    assert read(rank.p, prior, 2, rank.prove(prior, 2)) == expected_cold
    for slot in (0, 1, 2, *keys):
        assert read(rank.p, final, slot, rank.prove(final, slot)) == latest[slot]
        checked['detached_slot_answers'] += 1
    return dict(fanout=fanout, levels=height, rows_per_overwrite_cut=2*batch, rows=final.rows,
                actual_marked_cells_by_width={n: len(forest.layers[n]) for n in sorted(forest.layers)},
                last_partial_cut_observed_map_openings=len(path.maps), checked=dict(checked))


if __name__ == '__main__':
    print(json.dumps(dict(profiles=[compare(*p) for p in ((2,5,2),(4,3,3),(8,2,4))],
                          timing_run=False, complete_sota_confirmed=False), indent=2))
