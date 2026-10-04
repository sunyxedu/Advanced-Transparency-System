#!/usr/bin/env python3
"""Exact radix FIFO/local-block semantics and historical cost ledger.

Uses ideal exact sets and full reference vectors; not a compact authenticated
archive, proof encoding, security experiment or native performance benchmark.
"""
import argparse
from collections import deque
from dataclasses import dataclass
import hashlib
import itertools
import json
from pathlib import Path
import random

from check_buffered_trie_cost import Event, Oracle as BinaryOracle
from check_radix_select_phases import SelectPhases


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]


def ceil_div(a, b):
    return (a+b-1)//b


def ceil_log(value):
    return (max(1, value)-1).bit_length()


@dataclass(frozen=True)
class Local:
    begin: int
    end: int
    lower: int
    upper: int
    keys: frozenset
    children: tuple


@dataclass(frozen=True)
class Directory:
    children: tuple


@dataclass(frozen=True)
class Snapshot:
    depth: int
    prefix: int
    received: int
    begin: int
    lower: int
    upper: int
    buffer: tuple
    local: object
    directory: object
    head: int


class Current:
    def __init__(self):
        # received is a full reference oracle, NOT the claimed compact helper.
        self.received, self.buffer = [], []
        self.index = self.snapshot = None
        self.lower = self.upper = self.head = -1


class RadixOracle:
    def __init__(self, key_bits, digit_bits, capacity, block_size):
        assert min(key_bits, digit_bits, capacity, block_size) >= 1
        self.key_bits, self.digit_bits = key_bits, digit_bits
        self.radix = 1 << digit_bits
        self.height = ceil_div(key_bits, digit_bits)
        self.padding = self.height*digit_bits-key_bits
        self.capacity, self.block_size = capacity, block_size
        self.local_height = ceil_log(ceil_div(capacity, block_size))
        self.tau = ceil_log(capacity+1)
        self.events, self.roots = [], [None]
        self.heads, self.current = {}, {}
        self.flushes = self.movements = self.versions = self.buffer_rows = 0
        self.local_rows = self.local_nodes = self.distinct_rows = 0
        self.last = (0, 0, 0)

    def code(self, key):
        return key << self.padding

    def matches(self, key, depth, prefix):
        return self.code(key) >> ((self.height-depth)*self.digit_bits) == prefix

    def digit(self, key, depth):
        return (self.code(key) >> ((self.height-depth-1)*self.digit_bits)) & (self.radix-1)

    def local_tree(self, buffer, lower):
        if not buffer:
            return None
        blocks = ceil_div(len(buffer), self.block_size)

        def build(left, right):
            begin = left*self.block_size
            end = min(right*self.block_size, len(buffer))
            self.local_rows += end-begin
            self.local_nodes += 1
            keys = frozenset(self.events[p].key for p in buffer[begin:end])
            self.distinct_rows += len(keys)
            children = ()
            if right-left > 1:
                middle = (left+right)//2
                children = (build(left, middle), build(middle, right))
            return Local(begin, end, lower if begin == 0 else buffer[begin-1],
                         buffer[end-1], keys, children)
        return build(0, blocks)

    def append(self, key):
        assert 0 <= key < 1 << self.key_bits
        position = len(self.events)
        previous = self.heads.get(key, -1)
        self.events.append(Event(key, self.events[previous].count+1 if previous >= 0 else 1, previous))
        self.heads[key] = position
        before = (self.flushes, self.movements, self.versions)
        # Independent breadth-first delivery, then bottom-up snapshot emission.
        pending = deque([(0, 0, (position,))])
        touched, flushed = set(), set()
        while pending:
            depth, prefix, batch = pending.popleft()
            name = depth, prefix
            assert name not in touched and 0 < len(batch) <= self.capacity
            touched.add(name)
            node = self.current.setdefault(name, Current())
            assert all(self.matches(self.events[p].key, depth, prefix) for p in batch)
            assert not node.received or node.received[-1] < batch[0]
            node.received.extend(batch)
            node.upper = batch[-1]
            if depth:
                self.movements += len(batch)
            if depth == self.height:
                node.head = batch[-1]
                node.lower = node.upper
                continue
            if node.index is not None:
                for p in batch:
                    node.index.append(self.digit(self.events[p].key, depth))
            node.buffer.extend(batch)
            if len(node.buffer) >= self.capacity:
                if node.index is None:
                    # Before the first flush all receipts are still in buffer.
                    assert node.buffer == node.received
                    node.index = SelectPhases(self.radix)
                    for p in node.buffer:
                        node.index.append(self.digit(self.events[p].key, depth))
                old, node.buffer = node.buffer[:self.capacity], node.buffer[self.capacity:]
                node.lower = old[-1]
                self.flushes += 1
                flushed.add(name)
                buckets = {}
                for p in old:
                    label = self.digit(self.events[p].key, depth)
                    buckets.setdefault(label, []).append(p)
                for label, values in sorted(buckets.items()):
                    pending.append((depth+1, prefix*self.radix+label, tuple(values)))
            assert len(node.buffer) < self.capacity
        for depth, prefix in sorted(touched, reverse=True):
            node = self.current[depth, prefix]
            previous = node.snapshot
            if depth == self.height:
                local, directory, buffer = None, None, ()
            else:
                buffer = tuple(node.buffer)
                local = self.local_tree(buffer, node.lower)
                self.buffer_rows += len(buffer)
                if (depth, prefix) in flushed:
                    directory = Directory(tuple(
                        self.current[depth+1, prefix*self.radix+c].snapshot
                        if (depth+1, prefix*self.radix+c) in self.current else None
                        for c in range(self.radix)))
                else:
                    directory = previous.directory if previous is not None else None
            node.snapshot = Snapshot(depth, prefix, len(node.received), len(node.received)-len(buffer),
                                     node.lower, node.upper, buffer, local, directory, node.head)
            self.versions += 1
        self.roots.append(self.current[0, 0].snapshot)
        self.last = tuple(x-y for x, y in zip((self.flushes, self.movements, self.versions), before))
        self.check_budget()

    def check_budget(self):
        count = len(self.events)
        assert self.capacity*self.flushes == self.movements <= count*self.height
        assert self.versions <= count+self.radix*self.flushes
        assert self.buffer_rows <= (self.capacity-1)*self.versions
        assert self.buffer_rows <= count*self.capacity+self.radix*count*self.height
        assert self.local_rows <= self.buffer_rows*(1+self.local_height)
        assert self.local_nodes*self.block_size <= 2*self.buffer_rows+2*self.versions*self.block_size
        assert self.distinct_rows <= self.local_rows
        if self.capacity == self.radix*self.height:
            assert self.versions <= 2*count
            assert self.radix*self.flushes <= count

    def locate(self, depth, prefix, ordinal):
        steps = 0
        while depth:
            digit = prefix % self.radix
            prefix //= self.radix
            depth -= 1
            index = self.current[depth, prefix].index
            assert index is not None
            ordinal = index.at(digit, ordinal)
            steps += 1
        return ordinal, steps

    def nodes(self, checkpoint):
        pending = [self.roots[checkpoint]]
        while pending:
            node = pending.pop()
            if node is not None:
                yield node
                if node.directory is not None:
                    pending.extend(node.directory.children)

    @staticmethod
    def locals(node):
        pending = [node]
        while pending:
            item = pending.pop()
            if item is not None:
                yield item
                pending.extend(item.children)

    @staticmethod
    def block_path(local, offset):
        later, depth = [], 0
        while local.children:
            left, right = local.children
            if offset < right.begin:
                later.append(right)
                local = left
            else:
                local = right
            depth += 1
        assert local.begin <= offset < local.end
        return local, later, depth

    def accepts(self, checkpoint, key, claimed):
        """Ideal-set verifier for latestness structure, not a crypto verifier."""
        if claimed >= 0 and (claimed >= checkpoint or self.events[claimed].key != key):
            return False
        node = self.roots[checkpoint]
        while node is not None:
            if node.depth == self.height:
                return claimed == node.head
            if claimed in node.buffer:
                leaf, later, _ = self.block_path(node.local, node.buffer.index(claimed))
                in_block = [p for p in node.buffer[leaf.begin:leaf.end] if self.events[p].key == key]
                return in_block[-1] == claimed and all(key not in other.keys for other in later)
            if node.local is not None and key in node.local.keys:
                return False
            if node.directory is None:
                return claimed == -1
            node = node.directory.children[self.digit(key, node.depth)]
        return claimed == -1

    def query(self, checkpoint, key):
        node = self.roots[checkpoint]
        negative, block = [], ()
        visits = local_depth = source_selects = owner_selects = 0
        latest = -1
        while node is not None:
            visits += 1
            if node.depth == self.height:
                latest = node.head
                break
            if node.local is not None and key in node.local.keys:
                latest = max(p for p in node.buffer if self.events[p].key == key)
                leaf, later, local_depth = self.block_path(node.local, node.buffer.index(latest))
                negative.extend((node, other) for other in later)
                # Check exact suffix coverage independently of the binary path.
                offsets = sorted(i for other in later for i in range(other.begin, other.end))
                assert offsets == list(range(leaf.end, len(node.buffer)))
                block = node.buffer[leaf.begin:leaf.end]
                for offset in range(leaf.begin, leaf.end):
                    actual, steps = self.locate(node.depth, node.prefix, node.begin+offset)
                    assert actual == node.buffer[offset]
                    source_selects += steps
                break
            if node.local is not None:
                negative.append((node, node.local))
            if node.directory is None:
                break
            node = node.directory.children[self.digit(key, node.depth)]
        for owner_node, interval in negative:
            assert key not in interval.keys
            # One genuine source owner exercises global recovery. Selection of
            # a two-choice occupied vertex is NOT implemented by this oracle.
            offset = interval.begin+(key % (interval.end-interval.begin))
            position, steps = self.locate(owner_node.depth, owner_node.prefix, owner_node.begin+offset)
            assert position == owner_node.buffer[offset]
            assert interval.lower < position <= interval.upper
            assert self.events[position].key != key
            owner_selects += steps
        assert self.accepts(checkpoint, key, latest)
        assert visits <= self.height+1 and local_depth <= self.local_height
        assert len(negative) <= self.height+self.local_height
        assert len(block) <= self.block_size
        assert source_selects <= self.block_size*self.height
        assert owner_selects <= (self.height+self.local_height)*self.height
        history, p = [], latest
        while p >= 0:
            event = self.events[p]
            assert p < checkpoint and event.key == key
            history.append(p)
            p = event.previous
        history.reverse()
        assert all(self.events[p].count == j+1 for j, p in enumerate(history))
        return history, dict(trie_nodes=visits, negative_sets=len(negative), positive_rows=len(block),
                             local_path=local_depth, block_source_selects=source_selects,
                             single_owner_source_selects=owner_selects,
                             inverse_stride_select_budget=owner_selects*self.tau)

    def check_snapshot(self, checkpoint, keys, all_bad_claims=False):
        predicates = locations = checked_claims = rejected = 0
        for node in self.nodes(checkpoint):
            expected = [p for p in range(checkpoint) if self.matches(self.events[p].key, node.depth, node.prefix)]
            received = self.current[node.depth, node.prefix].received[:node.received]
            assert received == expected[:node.received]
            if node.depth == self.height:
                assert node.head == received[-1]
                continue
            assert tuple(received[node.begin:]) == node.buffer
            assert tuple(p for p in expected if node.lower < p <= node.upper) == node.buffer
            predicates += 1
            for interval in self.locals(node.local):
                actual = tuple(p for p in expected if interval.lower < p <= interval.upper)
                assert actual == node.buffer[interval.begin:interval.end]
                assert interval.keys == frozenset(self.events[p].key for p in actual)
                predicates += 1
            for offset, position in enumerate(node.buffer):
                actual, hops = self.locate(node.depth, node.prefix, node.begin+offset)
                assert actual == position and hops == node.depth
                locations += 1
        costs = []
        for key in keys:
            expected = [p for p in range(checkpoint) if self.events[p].key == key]
            got, cost = self.query(checkpoint, key)
            assert got == expected
            costs.append(cost)
            claims = {-1, checkpoint}
            if all_bad_claims:
                claims.update(range(checkpoint))
            else:
                claims.update(expected[:2]+expected[-2:])
                claims.update((0, checkpoint//2))
            for claimed in claims:
                accepted = self.accepts(checkpoint, key, claimed)
                assert accepted == (claimed == (expected[-1] if expected else -1))
                checked_claims += 1
                rejected += not accepted
        return dict(node_interval_predicates=predicates, old_source_locations=locations,
                    checked_claims=checked_claims, rejected_wrong_latest_claims=rejected, queries=len(keys),
                    costs=costs)

    def check_retained(self):
        snapshots, directories, locals_seen = {}, {}, {}
        pending = list(self.roots)
        while pending:
            node = pending.pop()
            if node is None or id(node) in snapshots:
                continue
            snapshots[id(node)] = node
            for interval in self.locals(node.local):
                assert id(interval) not in locals_seen
                locals_seen[id(interval)] = interval
            if node.directory is not None and id(node.directory) not in directories:
                directories[id(node.directory)] = node.directory
                pending.extend(node.directory.children)
        assert len(snapshots) == self.versions
        assert len(directories) == self.flushes
        assert len(locals_seen) == self.local_nodes
        assert sum(len(n.buffer) for n in snapshots.values()) == self.buffer_rows
        assert sum(n.end-n.begin for n in locals_seen.values()) == self.local_rows
        assert sum(len(n.keys) for n in locals_seen.values()) == self.distinct_rows
        assert sum(len(n.received) for (d, _), n in self.current.items() if d) == self.movements
        assert sum(len(n.received)//self.capacity for (d, _), n in self.current.items()
                   if d < self.height) == self.flushes
        indexed = [(d, n) for (d, _), n in self.current.items() if n.index is not None]
        assert len(indexed) <= self.flushes
        indexed_symbols = sum(n.index.size for _, n in indexed)
        assert indexed_symbols <= len(self.events)*self.height
        for depth, node in indexed:
            labels = [self.digit(self.events[p].key, depth) for p in node.received]
            node.index.check(labels, [])

    def counts(self):
        indexed = [n.index for n in self.current.values() if n.index is not None]
        return dict(events=len(self.events), key_bits=self.key_bits, digit_bits=self.digit_bits,
                    radix=self.radix, height=self.height, padding_bits=self.padding,
                    capacity=self.capacity, block_size=self.block_size,
                    endpoint_profile=self.capacity == self.radix*self.height and self.block_size == self.key_bits,
                    flushes=self.flushes, movements=self.movements, versions=self.versions,
                    buffer_rows=self.buffer_rows, local_rows=self.local_rows,
                    local_nodes=self.local_nodes, distinct_rows=self.distinct_rows,
                    child_directory_entries=self.radix*self.flushes,
                    live_buffer_rows=sum(len(n.buffer) for n in self.current.values()),
                    indexed_nodes=len(indexed), indexed_symbols=sum(x.size for x in indexed),
                    index_descriptor_slots=self.radix*len(indexed),
                    index_raw_payload_bits=sum(x.counts()['raw_reserved_payload_bits'] for x in indexed),
                    index_rebuilt_fields=sum(x.rebuilt_fields for x in indexed),
                    last_append=dict(zip(('flushes', 'movements', 'versions'), self.last)))


def add_checks(total, checked):
    for key, value in checked.items():
        if key != 'costs':
            total[key] = total.get(key, 0)+value


def exhaustive():
    totals = dict(streams=0, appended_events=0, original_checkpoints=0, binary_cross_checks=0)
    profiles = ((1, 1, 2, 1, 6), (2, 1, 4, 1, 5), (2, 2, 4, 2, 5),
                (3, 2, 8, 2, 3), (3, 3, 8, 2, 3), (3, 1, 2, 1, 3))
    for key_bits, digit_bits, capacity, block, length in profiles:
        for sequence in itertools.product(range(1 << key_bits), repeat=length):
            model = RadixOracle(key_bits, digit_bits, capacity, block)
            binary = BinaryOracle(key_bits, capacity) if digit_bits == 1 else None
            for key in sequence:
                model.append(key)
                if binary is not None:
                    binary.append(key)
                    assert (model.flushes, model.movements, model.versions) == (binary.flushes, binary.movements, binary.versions)
                    for query in range(1 << key_bits):
                        a, _ = model.query(len(model.events), query)
                        b, _ = binary.history(len(binary.events), query)
                        assert a == b
                        totals['binary_cross_checks'] += 1
                totals['appended_events'] += 1
            for checkpoint in range(length+1):
                add_checks(totals, model.check_snapshot(checkpoint, list(range(1 << key_bits)), True))
                totals['original_checkpoints'] += 1
            model.check_retained()
            totals['streams'] += 1
    return totals


def reverse_digits(value, radix, height):
    result = 0
    for _ in range(height):
        result = result*radix+(value % radix)
        value //= radix
    return result


def cascades():
    result = []
    for digit_bits, heights in ((1, range(1, 7)), (2, range(1, 5)), (3, range(1, 4)), (4, range(1, 3))):
        radix = 1 << digit_bits
        for height in heights:
            width = digit_bits*height
            capacity = radix*height
            count = capacity*radix**(height-1)
            model = RadixOracle(width, digit_bits, capacity, width)
            for i in range(count-1):
                model.append(reverse_digits(i % radix**height, radix, height))
            pending = model.counts()['live_buffer_rows']
            assert pending == count-1
            model.append(reverse_digits((count-1) % radix**height, radix, height))
            flushes = (radix**height-1)//(radix-1)
            assert model.last == (flushes, capacity*flushes, (radix**(height+1)-1)//(radix-1))
            assert model.movements == count*height
            assert model.counts()['live_buffer_rows'] == 0
            model.check_retained()
            checks = {}
            for checkpoint in sorted({0, 1, count//2, count-1, count}):
                add_checks(checks, model.check_snapshot(checkpoint, sorted({0, 1, (1 << width)//3, (1 << width)-1})))
            result.append(dict(**model.counts(), before_final_live_buffer_rows=pending, checked=checks))
    return result


def patterns():
    rng = random.Random(0xA4B2026)
    result = []
    for width, digit_bits, count in ((6, 1, 257), (6, 2, 257), (7, 2, 257),
                                   (8, 3, 257), (6, 4, 257), (2, 3, 37), (8, 2, 1027)):
        radix, height = 1 << digit_bits, ceil_div(width, digit_bits)
        universe = 1 << width
        data = dict(hot=[0]*count, cycle=[i % universe for i in range(count)],
                    random=[rng.randrange(universe) for _ in range(count)],
                    long_prefix=[rng.randrange(min(4, universe)) for _ in range(count)],
                    marker_interleaved=[0 if i % 2 == 0 else universe//2+(i//2) % (universe//2) for i in range(count)])
        for name, sequence in data.items():
            model = RadixOracle(width, digit_bits, radix*height, width)
            for key in sequence:
                model.append(key)
            model.check_retained()
            checks, maxima = {}, {}
            queries = sorted({0, 1, universe//2, universe-1, *[rng.randrange(universe) for _ in range(12)]})
            for checkpoint in sorted({0, 1, count//4, count//2, count-1, count}):
                checked = model.check_snapshot(checkpoint, queries)
                add_checks(checks, checked)
                for cost in checked['costs']:
                    for key, value in cost.items():
                        maxima[key] = max(maxima.get(key, 0), value)
            result.append(dict(pattern=name, **model.counts(), checked=checks, max_sampled_query_counts=maxima))
    return result


def symbolic():
    records = []
    for exponent in (4, 8, 12, 16, 24, 32, 64, 128):
        width = 1 << exponent
        for denominator in (2, 3, 4):
            digit_bits = max(1, exponent//denominator)
            radix = 1 << digit_bits
            height = ceil_div(width, digit_bits)
            capacity, block = radix*height, width
            local = ceil_log(ceil_div(capacity, block))
            tau = ceil_log(capacity+1)
            row_budget = 2*capacity*(1+local)
            header_budget = 4+4*ceil_div(capacity, block)
            # Formal substitution log L = kappa; all primitive constants remain
            # external. These are algebraic factors, not secure byte estimates.
            proof = block+(height+local)*(width+ceil_log(capacity+2))+height*digit_bits
            selects = (height+local)*height*tau+block*height
            assert radix**denominator <= width < (2*radix)**denominator
            assert height*digit_bits <= 2*width and local <= digit_bits+1
            assert row_budget <= 12*radix*width
            assert proof*exponent <= (8*denominator+5)*width*width
            assert selects*exponent <= (48*denominator**2+16*denominator)*width*width
            records.append(dict(key_bits=width, epsilon_denominator=denominator, digit_bits=digit_bits,
                                radix=radix, height=height, capacity=capacity, block_size=block,
                                local_height=local, inverse_stride=tau,
                                row_budget_per_event=row_budget, local_header_budget_per_event=header_budget,
                                query_unit_expression=proof, source_select_expression=selects,
                                normalized_row_ratio=[row_budget, radix*width],
                                normalized_query_ratio=[proof*exponent, width*width],
                                normalized_select_ratio=[selects*exponent, width*width]))
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', type=Path, default=HERE/'radix-buffer-cost-evidence.json')
    args = parser.parse_args()
    sources = [Path(__file__).resolve(), HERE/'check_buffered_trie_cost.py', HERE/'check_radix_select_phases.py']
    fingerprints = {str(p.relative_to(REPO)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sources}
    evidence = dict(kind='radix-fifo-local-block-historical-cost-screen', passed=False,
                    sources_sha256=fingerprints,
                    scope='Abstract radix FIFO, local interval/latestness semantics, retained-object counts and source-select composition; no authenticated encoding, cryptographic binding, measured runtime or SOTA claim',
                    representation='Full Python received-position arrays, immutable buffer tuples and frozensets are reference oracles; their allocations are NOT the proposed compressed archive',
                    exclusions='Local negative sets are ideal exact sets, not actual two-choice openings; inverse stride is charged symbolically; constant-time succinct unary select, raw hashing, certificates, seed retries, allocator costs and byte widths are not implemented',
                    keys='Abstract fixed-width keys with canonical zero padding of the last radix digit; marker-interleaved cases do not instantiate the native hash-to-key mapper')
    try:
        evidence['exhaustive'] = exhaustive()
        evidence['cascades'] = cascades()
        evidence['patterns'] = patterns()
        evidence['symbolic'] = symbolic()
        for name, value in fingerprints.items():
            assert hashlib.sha256((REPO/name).read_bytes()).hexdigest() == value
        evidence['passed'] = True
    except BaseException as error:
        evidence['failure'] = dict(type=type(error).__name__, message=str(error))
        raise
    finally:
        args.evidence.write_text(json.dumps(evidence, indent=2)+'\n')
    print(json.dumps(dict(passed=True, exhaustive=evidence['exhaustive'],
                          cascade_cases=len(evidence['cascades']), pattern_cases=len(evidence['patterns']),
                          symbolic_cases=len(evidence['symbolic']), evidence=str(args.evidence))))


if __name__ == '__main__':
    main()
