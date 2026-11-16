#!/usr/bin/env python3
"""Own-byte witness for the FIFO full-node cache bound, not a general lower bound.

Uses the existing raw replay solely to produce the legal index assignment trace.
Does not implement a new raw checkpoint/certificate adapter or measure timings.
"""

import argparse
from collections import Counter
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path

import check_selective_raw as raw
from fifo_buffer_archive import Profile, Tree, prove_batch, verify_batch


class Trace:
    def __init__(self, profile):
        self.tree, self.slots = Tree(profile), []

    def assign(self, slot):
        self.slots.append(slot)
        self.tree.append(slot)


class TraceSuite(raw.Suite):
    def __init__(self, trace):
        self.trace = trace
        config = {k: sha256(k.encode()).hexdigest() for k in
                  ('mapper_id', 'source_id', 'source_format', 'roster_id')}
        config.update(auditors=4, faults=1, quorum=3)
        super().__init__(config, dict(version='net-belt-raw-v1', word_bits=24,
                                     budget_bits=256, count_limit=(1 << 21)-1))

    def make_replay_index(self):
        return self.trace


def labels_on_long_side(mapper_id, count):
    lower = raw.MARKER >= (1 << 255)
    chosen, attempts = {}, 0
    while len(chosen) < count:
        label = b'fifo-cache-family/' + attempts.to_bytes(8, 'big')
        key = raw.key_for(mapper_id, label)
        attempts += 1
        if (key < raw.MARKER) == lower:
            assert key not in chosen
            chosen[key] = label
    return [chosen[k] for k in sorted(chosen)], lower, attempts


def reverse_bits(number, bits):
    out = 0
    for _ in range(bits):
        out, number = 2*out+(number & 1), number >> 1
    assert number == 0
    return out


def protected_nodes(tree, depth_limit):
    B = tree.p.degree
    found = []

    def walk(node, depth):
        assert node is not None
        found.append((depth, node))
        if depth < depth_limit:
            assert set(node.children) == set(range(B))
            for child in node.children.values():
                walk(child, depth+1)

    for side in range(B//2, B-1):
        walk(tree.root.children[side], 1)
    return found


def fixture(digit, packing, levels, counts):
    profile = Profile(bits=24, digit_bits=digit, pack=packing,
                      threshold=(1 << digit)*packing)
    B, b, D = profile.degree, profile.threshold, 1 << (digit*levels)
    s, power = 0, 1
    while power*B*2*b <= D:
        power *= B
        s += 1
    assert s >= 1 and D//B % b == 0
    trace = Trace(profile)
    suite = TraceSuite(trace)
    labels, lower, attempts = labels_on_long_side(suite.config['mapper_id'], D-2)
    replay = raw.Replay(suite, raw.decode_labels)
    raw_bytes = 0

    def append(labels_now):
        nonlocal raw_bytes
        record = raw.encode_record(labels_now, b'opaque')
        replay.append(record)
        raw_bytes += len(record)

    expected = [0]
    for j, label in enumerate(labels, 2):
        append([label])
        emitted = [1, 0, 2, 0 if lower else 1] if j == 2 else [1, j, j-1]
        expected += emitted
        assert trace.slots[-len(emitted):] == emitted
    assert trace.slots == expected and len(expected) == 3*D-4
    assert trace.tree.height == levels and trace.tree.slots == D
    # The final root's birth is inside the introduction of slot D/B.
    assert expected.index(D//B) == 3*(D//B)-3
    assert len(trace.tree.root.pending) == b-1
    for slot, _ in trace.tree.root.pending:
        assert slot == 1 or slot >= D-D//B
    append([])
    expected.append(1)
    assert trace.slots == expected and not trace.tree.root.pending
    initial = protected_nodes(trace.tree, s)
    assert all(not node.pending for _, node in initial)
    generations = {(node.lo, node.height): node.generation for _, node in initial}
    counts['initial_empty_protected_nodes'] += len(initial)
    aligned = trace.tree.snapshot()

    T = (b//2)*power-1
    assert T < D//4
    payloads = [D//2+2*reverse_bits(j, (D//4).bit_length()-1) for j in range(T)]
    assert len(set(payloads)) == T
    start = len(expected)
    for slot in payloads:
        append([labels[slot-2]])
        expected.extend((1, slot))
    assert trace.slots == expected
    assert len(expected) == 3*D-5+b*power
    assert len(trace.tree.root.pending) == b-2
    observed = protected_nodes(trace.tree, s)
    by_depth = Counter(depth for depth, _ in observed)
    weights = []
    t = (8*profile.digest_bytes+profile.bits-1)//profile.bits
    for depth, node in observed:
        pairs = list(node.pending)
        assert len(pairs) == b-packing and len({x for x, _ in pairs}) == b-packing
        assert all(x % 2 == 0 and row >= start for x, row in pairs)
        assert by_depth[depth] == (B//2-1)*B**(depth-1)
        flushes = node.generation-generations[node.lo, node.height]
        assert b*flushes+len(pairs) == packing*(B**(s-depth+1)-1)
        weight = 24+3*t+2*len(pairs)+(B*(1+t) if node.directory else 0)
        assert weight >= b
        weights.append((depth, weight))
    counts['saturated_protected_nodes'] += len(observed)
    latest = {slot: row for row, slot in enumerate(expected)}
    assert trace.tree.image() == latest
    hard = trace.tree.snapshot()
    targets = tuple(range(D//2+1, D-D//B, 2))
    assert len(targets) == (B//2-1)*D//(2*B)
    packets = []
    for slot in targets:
        packet, work = prove_batch(hard, (slot,)), Counter()
        assert verify_batch(hard.pin, (slot,), packet, work) == (latest[slot],)
        assert all(work['depth_'+str(depth)] == 1 for depth in range(s+1))
        counts['protected_depth_visits'] += s
        counts['hard_queries'] += 1
        if len(packets) < 4:
            packets.append((slot, packet, latest[slot]))

    # Exhaust every cache subset in small fixtures. Counts represent exact
    # conditional probabilities of a fresh uniform query, not sampled timings.
    if len(weights) <= 12:
        for mask in range(1 << len(weights)):
            budget, hits = 0, Counter()
            for i, (depth, weight) in enumerate(weights):
                if mask >> i & 1:
                    budget += weight
                    hits[depth] += 1
            miss_probability_sum = sum((1-Fraction(hits[d], by_depth[d])
                                        for d in range(1, s+1)), Fraction())
            deep = sum(b*by_depth[d] >= 2*budget for d in range(1, s+1))
            assert miss_probability_sum >= Fraction(deep, 2)
            for depth in range(1, s+1):
                assert Fraction(hits[depth], by_depth[depth]) <= min(
                    1, Fraction(budget, b*by_depth[depth]))
            counts['exhaustive_cache_subsets'] += 1
    for C in (0, b//2, b, 2*b, 8*b, 32*b, D):
        miss_lower = sum((max(Fraction(), 1-Fraction(C, b*by_depth[d]))
                          for d in range(1, s+1)), Fraction())
        deep = sum(b*by_depth[d] >= 2*C for d in range(1, s+1))
        assert miss_lower >= Fraction(deep, 2)
        counts['rational_capacity_bounds'] += 1

    # A later suffix actually changes old queried slots. Both pins stay usable.
    old_trace = trace.slots[:start]
    old_expected = {slot: row for row, slot in enumerate(old_trace)}
    for slot in targets[:5]:
        append([labels[slot-2]])
    trace.tree.accounting()
    trace.tree.detach()
    for slot, packet, answer in packets:
        assert prove_batch(hard, (slot,)) == packet
        assert verify_batch(hard.pin, (slot,), packet) == (answer,)
        assert verify_batch(aligned.pin, (slot,), prove_batch(aligned, (slot,))) == (old_expected[slot],)
        counts['detached_old_root_queries'] += 2
    counts['own_byte_raw_records'] += replay.raw.count
    counts['own_byte_assignments'] += len(trace.slots)
    counts['raw_input_bytes'] += raw_bytes
    counts['normalization_input_searches'] += attempts
    counts['profiles'] += 1
    return dict(degree=B, packing=packing, threshold=b, slots=D, levels=levels,
                saturated_depth=s, padding_records=T, hard_cut_rows=len(expected),
                protected_counts=dict(by_depth), targets=len(targets))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    counts = Counter()
    profiles = [fixture(*case, counts) for case in
                ((2, 1, 3), (2, 1, 4), (2, 2, 4), (2, 4, 5),
                 (2, 1, 6), (3, 1, 3), (3, 2, 4), (4, 1, 3))]
    result = dict(status='passed', counts=dict(counts), profiles=profiles,
                  timing_run=False, general_lower_bound=False,
                  full_raw_checkpoint_adapter=False)
    data = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(data)
    print(data, end='')


if __name__ == '__main__':
    main()
