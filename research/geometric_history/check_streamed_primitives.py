"""Exact one-pass proof/route comparisons; no performance benchmark."""

from dataclasses import replace
import json
from random import Random

from . import batch_openings as old_openings
from . import deterministic_routing as old_routing
from . import streamed_openings as streamed
from . import streamed_routing
from .buffered_transition import Disclosure
from .counted_history import build_tree
from .semantic_batches import Producer


class OnePass:
    """Reject accidental tape length/index/materialization access."""
    def __init__(self, values):
        self.values, self.read = iter(values), 0

    def __iter__(self):
        return self

    def __next__(self):
        value = next(self.values)
        self.read += 1
        return value

    def __len__(self):
        raise AssertionError('one-pass length access')

    def __length_hint__(self):
        raise AssertionError('one-pass materialization')

    def __getitem__(self, _):
        raise AssertionError('one-pass random access')


def rejected(action):
    try:
        action()
    except ValueError:
        return 1
    raise AssertionError('malformed stream accepted')


def main():
    rng = Random(202611144)
    counts = dict(net_proofs=0, net_positions=0, row_proofs=0, frontiers=0,
                  routes=0, controls=0, malformed_rejections=0)
    for budget in (16, 64, 256):
        producer = Producer(width=16, budget=budget)
        producer.batch(tuple(str(i % 59).encode() + b',extra|value' for i in range(81)))
        cp = producer.checkpoint
        for slots in ((), (0,), (cp.net.slots - 1,), tuple(range(cp.net.slots)),
                      tuple(range(0, cp.net.slots, 3)), tuple(range(1, cp.net.slots, 5))):
            proof = old_openings.net_open(producer.net.arena, producer.net.checkpoint, slots)
            expected, reference_work = old_openings.net_read(cp.net, slots, proof)
            supplied = OnePass(proof)
            actual, work = streamed.net_read(cp.net, slots, supplied)
            assert actual == expected and supplied.read == len(proof)
            assert all(work[k] == reference_work[k] for k in ('positions', 'hashes', 'pairs'))
            assert work['query_visits'] <= len(slots) * cp.net.capacity.bit_length()
            indices = tuple(sorted(set(actual)))
            old_rows = old_openings.tree_open(producer.row_tree, indices)
            assert streamed.tree_read(cp.context, 'row', cp.row_root, cp.net.cut,
                                      indices, OnePass(old_rows)) == old_openings.tree_read(
                                          cp.context, 'row', cp.row_root, cp.net.cut, indices, old_rows)
            counts['net_proofs'] += 1
            counts['net_positions'] += work['positions']
            counts['row_proofs'] += 1
            if proof:
                counts['malformed_rejections'] += rejected(
                    lambda: streamed.net_read(cp.net, slots, OnePass(proof[:-1])))
            counts['malformed_rejections'] += rejected(
                lambda: streamed.net_read(cp.net, slots, OnePass(proof + (Disclosure(None),))))
            if old_rows:
                counts['malformed_rejections'] += rejected(lambda: streamed.tree_read(
                    cp.context, 'row', cp.row_root, cp.net.cut, indices, OnePass(old_rows[:-1])))
            counts['malformed_rejections'] += rejected(lambda: streamed.tree_read(
                cp.context, 'row', cp.row_root, cp.net.cut, indices,
                OnePass(old_rows + (old_openings.Opaque('0' * 64),))))
            for at, item in enumerate(proof):
                if len(item.slot_order) >= 2:
                    changed = proof[:at] + (replace(item, slot_order=(0,) * len(item.slot_order)),) + proof[at + 1:]
                    counts['malformed_rejections'] += rejected(
                        lambda: streamed.net_read(cp.net, slots, OnePass(changed)))
                    break
    for count in range(34):
        old = build_tree('stream-frontier', 'test', tuple(range(count)))
        peaks = old_openings.peak_frontier(old)
        for added in (0, 1, 3, 9):
            values = tuple(range(count, count + added))
            reference = old_openings.extend_root('stream-frontier', 'test', count, old.root, peaks, values)
            frontier = streamed.AppendFrontier('stream-frontier', 'test', count, old.root, peaks)
            for value in OnePass(values):
                frontier.append(value)
            assert frontier.finish() == reference
            counts['frontiers'] += 1
    counts['malformed_rejections'] += rejected(lambda: frontier.append(0))
    counts['malformed_rejections'] += rejected(frontier.finish)
    counts['malformed_rejections'] += rejected(
        lambda: streamed.AppendFrontier('stream-frontier', 'test', count, '0' * 64, peaks))
    for power in range(9):
        size = 1 << power
        for _ in range(12):
            permutation = list(range(size))
            rng.shuffle(permutation)
            reference = old_routing.configure(permutation)
            assert tuple(streamed_routing.configure(permutation)) == reference
            items = tuple((i, 'whole-record', i * i) for i in range(size))
            destination = [None] * size
            for i, to in enumerate(permutation):
                destination[to] = items[i]
            supplied = OnePass(streamed_routing.configure(permutation))
            assert streamed_routing.route(items, supplied) == tuple(destination)
            assert supplied.read == old_routing.switch_count(size)
            counts['routes'] += 1
            counts['controls'] += supplied.read
    for bad in ((), (True,), (2,), (0, 0)):
        counts['malformed_rejections'] += rejected(
            lambda: streamed_routing.route(('left', 'right'), OnePass(bad)))
    counts['malformed_rejections'] += rejected(lambda: tuple(streamed_routing.configure((0, 0))))
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
