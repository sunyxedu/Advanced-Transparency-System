"""Force breadth-wide broadcast from one ordinary, already-existing log key."""

import argparse
from collections import Counter
import json
from pathlib import Path

import check_selective_raw as raw
from cold_fifo_witness import SourceTrace
import fifo_buffer_archive as fifo
from ordered_fifo_generation import Archive, Buffer, Profile, verify


class ObservedTree(fifo.Tree):
    """Drive an ordered residual with the actual FIFO receipts at each upper node."""

    def __init__(self, profile, bottom_height):
        super().__init__(profile)
        self.archive = Archive(Profile(profile.threshold, profile.pack))
        self.bottom_height = bottom_height
        self.buffers, self.pins = {}, {}
        self.watch = False
        self.fired, self.bottom_batches = {}, {}

    def _receive(self, node, lo, height, pairs, root_call=False):
        if height <= self.bottom_height:
            if self.watch and height == self.bottom_height:
                assert lo not in self.bottom_batches
                self.bottom_batches[lo] = tuple(pairs)
            return super()._receive(node, lo, height, pairs, root_call)
        coord = lo, height
        if coord not in self.buffers:
            self.buffers[coord] = Buffer(self.archive, (height << 32) | lo)
        buffer = self.buffers[coord]
        released = buffer.receive(pairs)
        result = super()._receive(node, lo, height, pairs, root_call)
        assert buffer.pending == list(result.pending) and buffer.generation == result.generation
        assert buffer.watermark == result.last + 1
        self.pins[coord] = buffer.publish(result.directory.digest if result.directory else self.archive.p.nil)
        if self.watch and released:
            assert coord not in self.fired
            self.fired[coord] = released
        return result


def check_profile(degree, bottom_height, height, pack, counts, *, on_assignment=None):
    bottom = degree**bottom_height
    slots = bottom * degree**height
    capacity = pack*degree
    source = raw.example_suite(threshold=2)
    source = raw.Suite(source.config, dict(source.source, word_bits=32, count_limit=1 << 20), threshold=2)
    trace = SourceTrace(source)
    tree = ObservedTree(fifo.Profile(24, degree.bit_length()-1, pack, capacity, 32), bottom_height)
    totals, root_start = Counter(), None

    def assign(pairs):
        nonlocal root_start
        for slot, row in pairs:
            assert tree.rows == row
            if root_start is None and slot >= slots//degree:
                root_start = row
            if slot >= slots//2:
                totals[slot//bottom] += 1
            tree.append(slot)
            if on_assignment is not None:
                on_assignment(slot, row, tree.watch)

    assign(trace.admit(tuple(range(2, slots)), False))
    assert tree.slots == slots and tree.height == height + bottom_height
    for bucket in range(slots//(2*bottom), slots//bottom):
        needed = (-totals[bucket]) % capacity
        assign(trace.admit([bucket*bottom] * needed, False))
        assert totals[bucket] % capacity == 0
    # Empty-label records have just the obligatory marker after initialization.
    for _ in range(capacity + (root_start - tree.rows) % capacity):
        trace.replay.append(raw.encode_record([], b'align'))
        pairs = trace.replay.index.batch
        trace.replay.index.batch = []
        assert len(pairs) == 1 and pairs[0][0] == 1
        assign(pairs)
    assert not tree.root.pending
    assert all(not buf.pending for (lo, _), buf in tree.buffers.items() if lo >= slots//2)
    assert all(n % capacity == 0 for n in totals.values())
    before_rows = tree.rows

    buckets = slots//(2*bottom)
    targets = set()
    for step in range(pack*buckets):
        cycle = step % buckets
        digit = cycle % (degree//2) + degree//2
        remaining = cycle//(degree//2)
        for _ in range(height - 1):
            digit = digit*degree + remaining % degree
            remaining //= degree
        target = bottom*digit + step//buckets
        assert target not in targets
        targets.add(target)
        pairs = trace.admit([target], False)
        assert [slot for slot, _ in pairs] == [1, target]
        assign(pairs[:1])
        if step + 1 == pack*buckets:
            # Only the second canonical assignment of the final real record is watched.
            selected = {coord: (tree.pins[coord], tuple(buf.pending))
                        for coord, buf in tree.buffers.items() if coord[0] >= slots//2}
            tree.watch = True
            before = tree.work['moved_pairs']
        assign(pairs[1:])
    assert tree.rows == before_rows + 2*pack*buckets
    high_pairs = 0
    for depth in range(1, height):
        local_height = height + bottom_height - depth
        span = degree**local_height
        coordinates = [(lo, local_height) for lo in range(slots//2, slots, span)]
        assert len(coordinates) == degree**depth//2
        for coord in coordinates:
            assert len(tree.fired[coord]) == capacity and not tree.buffers[coord].pending
        high_pairs += capacity*len(coordinates)
        counts['synchronized_high_upper_flushes'] += len(coordinates)
    bottom_pairs = 0
    for lo in range(slots//2, slots, bottom):
        batch = tree.bottom_batches[lo]
        assert len(batch) == pack and len({k for k, _ in batch}) == pack
        assert all(lo <= k < lo + bottom for k, _ in batch)
        bottom_pairs += len(batch)
    assert bottom_pairs == pack*buckets
    movement = tree.work['moved_pairs'] - before
    assert movement >= high_pairs >= bottom_pairs
    counts['high_bottom_recipients'] += buckets
    counts['distinct_high_pairs_at_bottom'] += bottom_pairs

    # Independently verify the original chronological root and older sorted
    # residuals with all mutable controls removed from the local archive.
    requests = tuple(sorted(targets))
    snapshot = tree.snapshot()
    recovered = fifo.verify_batch(snapshot.pin, requests, fifo.prove_batch(snapshot, requests), Counter())
    assert tuple(recovered) == tuple(trace.replay.index.last[k] for k in requests)
    counts['full_fifo_latest_openings'] += len(requests)
    archive = tree.archive.retain(root for root, _ in selected.values())
    for (lo, _), (root, pending) in selected.items():
        for key in {lo, pending[-1][0]} if pending else {lo}:
            expected = next((r for k, r in reversed(pending) if k == key), None)
            assert verify(archive.p, root, key, archive.prove(root, key)) == expected
            counts['detached_preburst_ordered_rank_proofs'] += 1
    return dict(degree=degree, pack=pack, bottom_span=bottom, upper_height=height, slots=slots,
                source_rows=tree.rows, final_raw_assignments=2, high_bottom_recipients=buckets,
                guaranteed_pairs_on_final_assignment=bottom_pairs, observed_all_fifo_moves=movement)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--json', type=Path)
    args = parser.parse_args()
    counts = Counter()
    profiles = ((2, 2, 4, 1), (2, 2, 6, 2), (4, 2, 2, 1), (4, 2, 3, 2), (8, 1, 2, 1))
    examples = [check_profile(*params, counts) for params in profiles]
    output = json.dumps(dict(passed=True, counts=dict(sorted(counts.items())), profiles=examples,
                        complete_sota_confirmed=False, timing_run=False), indent=2, sort_keys=True)
    if args.json:
        args.json.write_text(output + '\n')
    print(output)


if __name__ == '__main__':
    main()
