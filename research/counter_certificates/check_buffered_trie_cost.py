#!/usr/bin/env python3
"""Exact semantic/operation-count oracle for a synchronous FIFO key trie.

The oracle retains full Python tuples and literal select lists. It is not a
compact archive, authenticated log implementation, timing or security test.
"""
import argparse
from dataclasses import dataclass
import hashlib
import itertools
import json
from pathlib import Path
import random


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]


@dataclass(frozen=True)
class Event:
    key: int
    count: int
    previous: int


@dataclass(frozen=True)
class Snapshot:
    depth: int
    prefix: int
    received: int
    begin: int
    lower: int
    upper: int
    buffer: tuple
    children: tuple
    head: int


class Oracle:
    def __init__(self, width, capacity):
        assert width >= 1 and capacity >= 1
        self.width, self.capacity = width, capacity
        self.events, self.roots = [], [None]
        self.heads, self.streams = {}, {}
        self.flushes = self.movements = self.versions = 0
        self.buffer_rows = self.distinct_rows = self.internal_receives = 0
        self.last = None

    def matches(self, key, depth, prefix):
        return key >> (self.width-depth) == prefix

    def receive(self, old, depth, prefix, batch):
        assert batch and len(batch) <= self.capacity
        assert all(self.matches(self.events[p].key, depth, prefix) for p in batch)
        assert all(a < b for a, b in zip(batch, batch[1:]))
        stream = self.streams.setdefault((depth, prefix), [])
        assert not stream or stream[-1] < batch[0]
        assert old is None or old.received == len(stream)
        stream.extend(batch)
        self.versions += 1
        if depth:
            self.movements += len(batch)
        if depth == self.width:
            return Snapshot(depth, prefix, len(stream), len(stream), stream[-1],
                            stream[-1], (), (None, None), batch[-1])
        self.internal_receives += 1
        buffer = (old.buffer if old else ()) + tuple(batch)
        children = list(old.children if old else (None, None))
        if len(buffer) >= self.capacity:
            self.flushes += 1
            flushed, buffer = buffer[:self.capacity], buffer[self.capacity:]
            for bit in (0, 1):
                child_batch = [p for p in flushed if
                               (self.events[p].key >> (self.width-depth-1)) & 1 == bit]
                if child_batch:
                    children[bit] = self.receive(children[bit], depth+1, 2*prefix+bit, child_batch)
        assert len(buffer) < self.capacity
        begin = len(stream)-len(buffer)
        self.buffer_rows += len(buffer)
        self.distinct_rows += len({self.events[p].key for p in buffer})
        return Snapshot(depth, prefix, len(stream), begin,
                        stream[begin-1] if begin else -1, stream[-1],
                        tuple(buffer), tuple(children), -1)

    def append(self, key):
        assert 0 <= key < 1 << self.width
        previous = self.heads.get(key, -1)
        count = self.events[previous].count+1 if previous >= 0 else 1
        position = len(self.events)
        self.events.append(Event(key, count, previous))
        self.heads[key] = position
        before = (self.flushes, self.movements, self.versions)
        root = self.receive(self.roots[-1], 0, 0, [position])
        self.roots.append(root)
        self.last = tuple(a-b for a, b in zip((self.flushes, self.movements, self.versions), before))
        self.check_budget()

    def check_budget(self):
        count = len(self.events)
        assert self.capacity*self.flushes == self.movements <= count*self.width
        assert self.versions <= count+2*self.flushes
        assert self.buffer_rows <= (self.capacity-1)*self.internal_receives
        assert self.buffer_rows <= count*(self.capacity-1)+2*count*self.width
        assert self.distinct_rows <= self.buffer_rows
        assert len(self.streams) <= self.versions

    def locate(self, depth, prefix, ordinal, jump=1):
        """Literal select, using even FUTURE-grown received streams.

        A jump is a correctness identity only, not a constant-time succinct
        multi-symbol index. Neither these arrays nor their scans are costed
        as the proposed compact representation.
        """
        steps = 0
        while depth:
            span = depth % jump or min(jump, depth)
            above, parent = depth-span, prefix >> span
            label = prefix & ((1 << span)-1)
            stream = self.streams[above, parent]
            candidates = [j for j, p in enumerate(stream) if
                          (self.events[p].key >> (self.width-depth)) & ((1 << span)-1) == label]
            ordinal = candidates[ordinal]
            depth, prefix = above, parent
            steps += 1
        return ordinal, steps

    def latest(self, checkpoint, key):
        node = self.roots[checkpoint]
        path = []
        while node is not None:
            path.append(node)
            if node.depth == self.width:
                assert node.prefix == key
                return node.head, path
            hits = [p for p in node.buffer if self.events[p].key == key]
            if hits:
                return hits[-1], path
            bit = (key >> (self.width-node.depth-1)) & 1
            node = node.children[bit]
        return -1, path

    def history(self, checkpoint, key):
        position, path = self.latest(checkpoint, key)
        result = []
        while position >= 0:
            assert position < checkpoint
            event = self.events[position]
            assert event.key == key
            result.append(position)
            position = event.previous
        result.reverse()
        for index, p in enumerate(result):
            assert self.events[p].count == index+1
        return result, path

    def nodes(self, checkpoint):
        todo = [self.roots[checkpoint]]
        while todo:
            node = todo.pop()
            if node is not None:
                yield node
                todo.extend(node.children)

    def check_snapshot(self, checkpoint, keys=None, jump=1):
        """Independent literal source filter is the semantic oracle."""
        node_count = lookups = 0
        for node in self.nodes(checkpoint):
            node_count += 1
            matching = [p for p in range(checkpoint) if
                        self.matches(self.events[p].key, node.depth, node.prefix)]
            received = self.streams[node.depth, node.prefix][:node.received]
            assert received == matching[:node.received]
            assert len(received) == node.received
            if node.depth == self.width:
                assert node.head == received[-1]
                continue
            assert tuple(received[node.begin:]) == node.buffer
            # Membership uses only the committed prefix and global-time bounds.
            by_predicate = tuple(p for p in matching if node.lower < p <= node.upper)
            assert by_predicate == node.buffer
            for ordinal in range(node.begin, node.received):
                expected = received[ordinal]
                got, calls = self.locate(node.depth, node.prefix, ordinal)
                accelerated, hops = self.locate(node.depth, node.prefix, ordinal, jump)
                assert got == accelerated == expected
                assert calls == node.depth
                assert hops <= (node.depth+jump-1)//jump
                lookups += 1
            for child in node.children:
                if child is not None and node.buffer:
                    assert node.buffer[0] > child.upper
        if keys is None:
            keys = range(1 << self.width)
        query_count = 0
        for key in keys:
            expected = [p for p in range(checkpoint) if self.events[p].key == key]
            got, path = self.history(checkpoint, key)
            assert got == expected
            assert len(path) <= self.width+1
            query_count += 1
        return node_count, lookups, query_count

    def counts(self):
        nodes = list(self.nodes(len(self.events)))
        live = sum(len(node.buffer) for node in nodes)
        leaves = sum(node.depth == self.width for node in nodes)
        return dict(events=len(self.events), key_bits=self.width, capacity=self.capacity,
                    flushes=self.flushes, movements=self.movements, versions=self.versions,
                    buffer_rows=self.buffer_rows, distinct_rows=self.distinct_rows,
                    routing_bits=sum(len(v) for (d, _), v in self.streams.items() if d < self.width),
                    created_nodes=len(self.streams), live_buffer_rows=live,
                    current_nodes=len(nodes), current_leaf_heads=leaves,
                    last_append=dict(zip(('flushes', 'movements', 'versions'), self.last or (0, 0, 0))))

    def check_retained(self):
        # Independently traverse the union of ALL original roots. Receives may
        # reuse a subtree, so counting each root's nodes separately is wrong.
        retained = {}
        todo = list(self.roots)
        while todo:
            node = todo.pop()
            if node is None or id(node) in retained:
                continue
            retained[id(node)] = node
            todo.extend(node.children)
        assert len(retained) == self.versions
        assert sum(len(n.buffer) for n in retained.values()) == self.buffer_rows
        assert sum(len(v) for (d, _), v in self.streams.items() if d) == self.movements
        assert sum(len(v)//self.capacity for (d, _), v in self.streams.items()
                   if d < self.width) == self.flushes
        assert {(n.depth, n.prefix) for n in self.nodes(len(self.events))} == set(self.streams)


def reverse_bits(value, width):
    result = 0
    for _ in range(width):
        result = 2*result+(value & 1)
        value >>= 1
    return result


def exhaustive():
    streams = events = checkpoints = nodes = locations = queries = 0
    for width, length, capacities in ((2, 5, (1, 2, 3, 4)), (3, 3, (2, 3, 4))):
        for sequence in itertools.product(range(1 << width), repeat=length):
            for capacity in capacities:
                model = Oracle(width, capacity)
                for key in sequence:
                    model.append(key)
                    a, b, c = model.check_snapshot(len(model.events), jump=2)
                    nodes, locations, queries = nodes+a, locations+b, queries+c
                    checkpoints += 1
                    events += 1
                # Repeat at original roots AFTER appending future Events.
                for checkpoint in range(length):
                    a, b, c = model.check_snapshot(checkpoint, jump=2)
                    nodes, locations, queries = nodes+a, locations+b, queries+c
                    checkpoints += 1
                model.check_retained()
                streams += 1
    return dict(streams=streams, appended_events=events, original_checkpoints=checkpoints,
                node_predicate_checks=nodes, old_or_current_location_checks=locations,
                latest_and_complete_history_queries=queries)


def cascade_checks():
    records = []
    for width in range(1, 10):
        for capacity in (2, 4, 8, 16):
            count = capacity*(1 << (width-1))
            model = Oracle(width, capacity)
            for i in range(count-1):
                model.append(reverse_bits(i % (1 << width), width))
            pending = model.counts()
            assert pending['live_buffer_rows'] == count-1
            assert pending['current_leaf_heads'] == 0
            for node in model.nodes(count-1):
                assert len(node.buffer) == (capacity-1 if node.depth == 0 else capacity//2)
            model.append(reverse_bits((count-1) % (1 << width), width))
            assert model.last == ((1 << width)-1, capacity*((1 << width)-1), (1 << (width+1))-1)
            counts = model.counts()
            assert counts['live_buffer_rows'] == 0
            assert counts['current_leaf_heads'] == 1 << width
            assert counts['movements'] == count*width
            assert counts['routing_bits'] == count*width
            sample = sorted({0, count//3, count//2, count-1, count})
            keys = sorted({0, 1, (1 << width)//3, (1 << width)-1})
            for checkpoint in sample:
                # Limit the large-state predicate scans; all keys in each chosen
                # query are still checked by literal source history.
                for key in keys:
                    actual, _ = model.history(checkpoint, key)
                    assert actual == [p for p in range(checkpoint) if model.events[p].key == key]
            if width <= 5:
                for checkpoint in sample:
                    model.check_snapshot(checkpoint, keys, jump=max(1, width//2))
            model.check_retained()
            records.append(dict(**counts, before_final_live_buffer_rows=pending['live_buffer_rows']))
    return records


def pattern_checks():
    rng = random.Random(0xF1F0)
    records = []
    for width, count in ((6, 257), (9, 2051)):
        universe = 1 << width
        patterns = dict(hot=[0]*count,
                        random=[rng.randrange(universe) for _ in range(count)],
                        bit_reversal=[reverse_bits(i % universe, width) for i in range(count)],
                        long_prefix=[rng.randrange(4) for _ in range(count)],
                        # Abstract marker layout, not native hash-to-key encoding.
                        marker_interleaved=[0 if i % 2 == 0 else (universe//2)+
                            reverse_bits((i//2) % (universe//2), width-1) for i in range(count)])
        for name, sequence in patterns.items():
            for capacity in (2, width, 2*width):
                model = Oracle(width, capacity)
                for key in sequence:
                    model.append(key)
                checkpoint_counts = []
                keys = sorted(set([0, 1, universe//2, universe-1] + [rng.randrange(universe) for _ in range(12)]))
                for checkpoint in sorted({0, 1, count//4, count//2, count-1, count}):
                    a, b, c = model.check_snapshot(checkpoint, keys, jump=max(1, width.bit_length()-1))
                    checkpoint_counts.append(dict(checkpoint=checkpoint, nodes=a, locations=b, queries=c))
                model.check_retained()
                records.append(dict(pattern=name, **model.counts(), checked_original_roots=checkpoint_counts))
    return records


def symbolic_cascades():
    records = []
    for width in (16, 32, 64, 128, 256, 512, 1024):
        capacity = 1 << (width-1).bit_length()
        count = capacity*(1 << (width-1))
        moved = capacity*((1 << width)-1)
        assert count <= moved < 2*count
        assert width <= count.bit_length() <= 2*width
        records.append(dict(key_bits=width, capacity=capacity, events=count,
                            last_movements=moved, before_final_live_buffer_rows=count-1,
                            last_versions=(1 << (width+1))-1))
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', type=Path, default=HERE/'buffered-trie-cost-evidence.json')
    args = parser.parse_args()
    source = Path(__file__).resolve()
    fingerprint = hashlib.sha256(source.read_bytes()).hexdigest()
    evidence = dict(kind='fifo-buffered-key-trie-semantic-and-cost-screen', passed=False,
                    scope='Exact FIFO semantics, historical ordinal identities and logical operation counts; no compact implementation, timings, cryptographic proof or SOTA claim',
                    source_sha256={str(source.relative_to(REPO)): fingerprint},
                    representation='Oracle uses full immutable buffers, full received-position lists and literal select scans; these Python allocations are NOT linear-space evidence',
                    keys='Abstract fixed-width integers, including one marker-shaped family; not native SHA-encoded mapper keys or a hash-preimage attack',
                    jumps='Multi-level select identity checked with literal scans; no constant-time online multi-symbol succinct index is implemented',
                    history='Canonical previous-position links and counts checked against literal source prefixes; hash-chain security and wire verification are outside this oracle')
    try:
        evidence['exhaustive'] = exhaustive()
        evidence['cascades'] = cascade_checks()
        evidence['patterns'] = pattern_checks()
        evidence['symbolic_cascades'] = symbolic_cascades()
        assert hashlib.sha256(source.read_bytes()).hexdigest() == fingerprint
        evidence['passed'] = True
    except BaseException as error:
        evidence['failure'] = dict(type=type(error).__name__, message=str(error))
        raise
    finally:
        args.evidence.write_text(json.dumps(evidence, indent=2)+'\n')
    print(json.dumps(dict(passed=True, exhaustive=evidence['exhaustive'],
                          cascade_cases=len(evidence['cascades']), patterns=len(evidence['patterns']),
                          symbolic_cases=len(evidence['symbolic_cascades']), evidence=str(args.evidence))))


if __name__ == '__main__':
    main()
