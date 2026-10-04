#!/usr/bin/env python3
"""Actual hashed openings for the small-buffer relation, under audited roots.

The producer uses full reference snapshots and source vectors. Deterministic
fixture seeds are NOT a secure online sampler. This checks detached parsing,
binding and rejection behavior, not compact storage, speed or a security level.
"""
import argparse
from collections import Counter
import hashlib
import itertools
import json
from pathlib import Path
import random

from check_radix_buffer_cost import RadixOracle
from check_small_radix_tradeoff import capacities
import radix_buffer_wire as wire


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]


def tree_levels(profile, leaves, tag):
    assert leaves and len(leaves) & (len(leaves)-1) == 0
    levels = [leaves]
    while len(levels[-1]) > 1:
        previous = levels[-1]
        levels.append([wire.digest(tag, profile, previous[i], previous[i+1])
                       for i in range(0, len(previous), 2)])
    return levels


def siblings(levels, position):
    result = []
    for row in levels[:-1]:
        result.append(row[position ^ 1])
        position //= 2
    return result


class Table:
    """Independent DFS forest orientation, plus an actually packed inverse."""
    def __init__(self, profile, events, identity):
        self.profile = profile
        representatives = {}
        for ordinal, event in enumerate(events):
            representatives.setdefault(event[1], ordinal)
        keys = list(representatives)  # Canonical first-occurrence order.
        part, vertices, blocks = wire.geometry(len(keys))
        for attempt in range(256):
            seed = wire.digest('FIXTURE-SEED-NOT-SECURE-SAMPLING', profile, identity, attempt)
            edges = [wire.endpoints(profile, seed, key, part) for key in keys]
            parents = list(range(vertices))

            def find(vertex):
                while parents[vertex] != vertex:
                    parents[vertex] = parents[parents[vertex]]
                    vertex = parents[vertex]
                return vertex

            for x, y in edges:
                left, right = find(x), find(y)
                if left == right:
                    break
                parents[left] = right
            else:
                break
        else:
            raise AssertionError('diagnostic fixture trial budget exhausted')
        graph = [[] for _ in range(vertices)]
        for index, (x, y) in enumerate(edges):
            graph[x].append((y, index))
            graph[y].append((x, index))
        cells, owners, visited = [0]*vertices, {}, set()
        for root in range(vertices):
            if root in visited:
                continue
            visited.add(root)
            stack = [(root, -1)]
            while stack:
                parent, grandparent = stack.pop()
                for child, edge in graph[parent]:
                    if child == grandparent:
                        continue
                    assert child not in visited
                    visited.add(child)
                    cells[child] = ((cells[parent] & 1) ^ int(child >= part)) | 2
                    owners[child] = representatives[keys[edge]]
                    stack.append((child, parent))
        packed = sum(value << (2*vertex) for vertex, value in enumerate(cells))
        self.payloads = [((packed >> (256*i)) & ((1 << 256)-1)).to_bytes(32, 'little').hex()
                         for i in range(blocks)]
        self.levels = tree_levels(profile, [wire.digest('set-block', profile, vertices, i, payload)
                                           for i, payload in enumerate(self.payloads)], 'set-node')
        self.descriptor = [len(keys), seed, self.levels[-1][0]]
        self.inverse_width = profile[2].bit_length()
        self.inverse = sum((ordinal+1) << (vertex*self.inverse_width) for vertex, ordinal in owners.items())
        self.attempts, self.vertices = attempt+1, vertices
        for key in keys:
            selected, occupied = self.slot(key)
            assert occupied and self.owner(selected) == representatives[key]
        assert len(owners) == len(keys)

    def open(self, key):
        part, _, _ = wire.geometry(self.descriptor[0])
        return [[vertex//128, self.payloads[vertex//128], siblings(self.levels, vertex//128)]
                for vertex in wire.endpoints(self.profile, self.descriptor[1], key, part)]

    def slot(self, key):
        return wire.checked_slot(self.profile, self.descriptor, key, self.open(key))

    def owner(self, vertex):
        value = (self.inverse >> (vertex*self.inverse_width)) & ((1 << self.inverse_width)-1)
        assert value > 0
        return value-1


class DiagnosticArchive:
    def __init__(self, profile, sequence):
        width, a, capacity, *_ = wire.parameters(profile)
        self.profile, self.sequence = profile, list(sequence)
        self.model = RadixOracle(width, a, capacity, capacity)
        for key in sequence:
            self.model.append(key)
        self.events, heads = [], {}
        for position, key in enumerate(sequence):
            count, previous = heads.get(key, (0, wire.chain_empty(profile, key)))
            value = wire.digest('fixture-record', profile, position, key)
            chain = wire.chain_next(profile, key, previous, position, value, count+1)
            self.events.append([position, key, value, count+1, chain])
            heads[key] = count+1, chain
            assert count+1 == self.model.events[position].count
        self.nodes, self.source_cache = {}, {}

    def source_root(self, start, count):
        if (start, count) in self.source_cache:
            return self.source_cache[start, count]
        if count == 0:
            root = wire.digest('source-empty', self.profile)
        elif count == 1:
            root = wire.digest('source-leaf', self.profile, self.events[start])
        else:
            split = 1 << ((count-1).bit_length()-1)
            root = wire.digest('source-node', self.profile, self.source_root(start, split),
                               self.source_root(start+split, count-split))
        self.source_cache[start, count] = root
        return root

    def source_open(self, count, position):
        def descend(start, size):
            if size == 1:
                return []
            split = 1 << ((size-1).bit_length()-1)
            if position < start+split:
                return descend(start, split)+[self.source_root(start+split, size-split)]
            return descend(start+split, size-split)+[self.source_root(start, split)]
        assert 0 <= position < count
        return [self.events[position], descend(0, count)]

    def build_node(self, node):
        if node is None:
            return dict(root=wire.empty_trie(self.profile))
        if id(node) in self.nodes:
            return self.nodes[id(node)]
        if node.depth == self.model.height:
            header = ['leaf', node.depth, node.prefix, node.received, node.upper, self.events[node.head]]
            result = dict(header=header)
        else:
            events = [self.events[p] for p in node.buffer]
            table = Table(self.profile, events, [node.depth, node.prefix, node.received, node.begin]) if events else None
            children = (node.directory.children if node.directory is not None else (None,)*self.model.radix)
            roots = [self.build_node(child)['root'] for child in children]
            levels = tree_levels(self.profile, [wire.digest('child-slot', self.profile, i, root)
                                               for i, root in enumerate(roots)], 'child-node')
            header = ['node', node.depth, node.prefix, node.received, node.begin, node.lower, node.upper,
                      len(events), table.descriptor if table else None,
                      wire.digest('buffer', self.profile, events), levels[-1][0]]
            result = dict(header=header, table=table, children=children, roots=roots, levels=levels, events=events)
        result['root'] = wire.digest('trie-node', self.profile, header)
        self.nodes[id(node)] = result
        return result

    def checkpoint(self, count):
        root = self.build_node(self.model.roots[count])['root']
        return [count, wire.checkpoint_hash(self.profile, count, self.source_root(0, count), root)]

    def exclusion(self, count, node, key):
        table = self.build_node(node)['table']
        if table is None:
            return ['empty']
        selected, occupied = table.slot(key)
        if not occupied:
            return ['free', table.open(key)]
        ordinal = table.owner(selected)
        # This is the actual packed vertex inverse followed by the checked
        # append-only source-select index, not a stored global owner pointer.
        position, _ = self.model.locate(node.depth, node.prefix, node.begin+ordinal)
        assert position == node.buffer[ordinal]
        owner = self.events[position][1]
        assert owner != key
        return ['collision', table.open(key), self.source_open(count, position), table.open(owner)]

    def prove(self, count, key, forced=None):
        forced = forced or {}
        node, steps, answer = self.model.roots[count], [], None
        while node is not None:
            product = self.build_node(node)
            if node.depth == self.model.height:
                steps.append([product['header'], 'leaf'])
                answer = self.events[node.head]
                break
            hits = [event for event in product['events'] if event[1] == key]
            if hits and id(node) not in forced:
                recovered = [self.model.locate(node.depth, node.prefix, node.begin+i)[0]
                             for i in range(len(node.buffer))]
                assert recovered == list(node.buffer)
                steps.append([product['header'], 'buffer', [self.events[p] for p in recovered]])
                answer = hits[-1]
                break
            negative = forced[id(node)] if id(node) in forced else self.exclusion(count, node, key)
            digit = self.model.digit(key, node.depth)
            steps.append([product['header'], 'descend', negative, product['roots'][digit],
                          siblings(product['levels'], digit)])
            node = product['children'][digit]
        else:
            steps.append(['absent'])
        return wire.encode([1, count, self.source_root(0, count), self.build_node(self.model.roots[count])['root'], steps, answer])

    def history(self, count, key):
        return [[event[0], event[2]] for event in self.events[:count] if event[1] == key]


def changed_hash(value):
    return ('1' if value[0] == '0' else '0')+value[1:]


def check_query(archive, count, key, cases, mutate=False):
    profile, cp = archive.profile, archive.checkpoint(count)
    proof = archive.prove(count, key)
    expected = next((event for event in reversed(archive.events[:count]) if event[1] == key), None)
    assert wire.verify_latest(profile, cp, key, proof) == (True, expected)
    history = archive.history(count, key)
    assert wire.verify_history(profile, cp, key, proof, history)
    cases['latest'] += 1
    cases['history'] += 1
    envelope = json.loads(proof)
    for step in envelope[4]:
        if len(step) >= 2:
            if step[1] == 'descend':
                cases['exclusion_'+step[2][0]] += 1
            else:
                cases['terminal_'+step[1]] += 1
    if not mutate:
        return
    mutations = []

    def change(edit):
        copied = json.loads(proof)
        edit(copied)
        mutations.append(wire.encode(copied))

    change(lambda e: e.__setitem__(2, changed_hash(e[2])))
    change(lambda e: e.__setitem__(3, changed_hash(e[3])))
    change(lambda e: e.__setitem__(1, count+1))
    change(lambda e: e.__setitem__(0, True))
    change(lambda e: e[4].append(['absent']))
    change(lambda e: e.__setitem__(5, None if expected is not None else [0, key, '0'*64, 1, '0'*64]))
    if expected is not None:
        change(lambda e: e[5].__setitem__(0, True))
    if envelope[4][0] != ['absent']:
        change(lambda e: e[4][0][0].__setitem__(2, e[4][0][0][2]+1))
    for i, step in enumerate(envelope[4]):
        if len(step) >= 2 and step[1] == 'buffer':
            change(lambda e, i=i: e[4][i][2][0].__setitem__(2, changed_hash(e[4][i][2][0][2])))
            if len(step[2]) > 1:
                change(lambda e, i=i: e[4][i][2].reverse())
            earlier = [event for event in step[2] if event[1] == key and event != expected]
            if earlier:
                change(lambda e, earlier=earlier: e.__setitem__(5, earlier[0]))
                cases['older_in_positive_buffer'] += 1
        if len(step) >= 2 and step[1] == 'descend':
            change(lambda e, i=i: e[4][i][4].__setitem__(0, changed_hash(e[4][i][4][0])))
            if step[2][0] != 'empty':
                change(lambda e, i=i: e[4][i].__setitem__(2, ['empty']))
            if step[2][0] in ('free', 'collision'):
                change(lambda e, i=i: e[4][i][2][1][0].__setitem__(1, changed_hash(e[4][i][2][1][0][1])))
            if step[2][0] == 'collision':
                change(lambda e, i=i: e[4][i][2][2][0].__setitem__(0, count))
    mutations.extend([proof+b' ', proof[:-1], b'null', b'[]', b'{"a":1,"a":2}', b'\xff'])
    for bad in mutations:
        assert not wire.verify_latest(profile, cp, key, bad)[0]
    cases['rejected_wire_mutations'] += len(mutations)
    other = profile[:]
    other[3] = changed_hash(other[3])
    assert not wire.verify_latest(other, cp, key, proof)[0]
    cases['rejected_context_replay'] += 1
    if count:
        assert not wire.verify_latest(profile, archive.checkpoint(count-1), key, proof)[0]
        cases['rejected_checkpoint_replay'] += 1
    if history:
        alternatives = [history[:-1], history+history[-1:]]
        corrupt = [row[:] for row in history]
        corrupt[0][1] = changed_hash(corrupt[0][1])
        alternatives.append(corrupt)
        if len(history) > 1:
            alternatives.append(list(reversed(history)))
        for bad in alternatives:
            assert not wire.verify_history(profile, cp, key, proof, bad)
        cases['rejected_history_mutations'] += len(alternatives)


def exhaustive(cases):
    for width, a, length in ((2, 1, 4), (3, 1, 2)):
        for capacity in capacities(width, a):
            profile = [width, a, capacity, 'a1'*32]
            for sequence in itertools.product(range(1 << width), repeat=length):
                archive = DiagnosticArchive(profile, sequence)
                for count in range(length+1):
                    for key in range(1 << width):
                        check_query(archive, count, key, cases, count == length and key == 0)
                    cases['original_checkpoints'] += 1
                cases['streams'] += 1


def patterns(cases):
    rng = random.Random(0xC01D2026)
    stats = []
    for width, a, length in ((6, 1, 65), (8, 2, 131), (10, 3, 129), (16, 3, 131), (128, 3, 259)):
        universe = 1 << width
        sequences = dict(hot=[1]*length, cycle=[i % 7 for i in range(length)],
                         random=[rng.randrange(universe) for _ in range(length)],
                         marker=[0 if i % 2 == 0 else universe//2+(i//2) % (universe//2)
                                 for i in range(length)])
        for name, sequence in sequences.items():
            for capacity in capacities(width, a):
                profile = [width, a, capacity, 'a1'*32]
                archive = DiagnosticArchive(profile, sequence)
                cuts = sorted({0, 1, length//4, length//2, length-1, length})
                keys = sorted({0, 1, universe-1, *sequence[::max(1, length//8)],
                               *[rng.randrange(universe) for _ in range(4)]})
                for count in cuts:
                    for key in keys:
                        check_query(archive, count, key, cases, True)
                    cases['original_checkpoints'] += 1
                # Construct an independent prefix-only archive: later arrivals
                # must change neither its old checkpoint nor its proof bytes.
                cut = length//2
                before = DiagnosticArchive(profile, sequence[:cut])
                assert before.checkpoint(cut) == archive.checkpoint(cut)
                for key in keys:
                    assert before.prove(cut, key) == archive.prove(cut, key)
                    cases['unchanged_proof_after_future_appends'] += 1
                tables = [node['table'] for node in archive.nodes.values() if node.get('table')]
                stats.append(dict(pattern=name, profile=profile[:3], events=length,
                                  materialized_fixture_nodes=len(archive.nodes), checked_tables=len(tables),
                                  max_trials=max(table.attempts for table in tables),
                                  max_table_blocks=max(len(table.payloads) for table in tables)))
                cases['pattern_streams'] += 1
    return stats


def boundary_attacks(cases):
    """Every forged owner has a VALID opening under the very same source root."""
    rng = random.Random(0xF017)
    profile = [8, 2, 8, 'a1'*32]
    sequence = [rng.randrange(256) for _ in range(257)]
    archive = DiagnosticArchive(profile, sequence)
    found = {}
    for count in range(20, len(sequence)+1):
        cp, source = archive.checkpoint(count), archive.source_root(0, count)
        for node in archive.model.nodes(count):
            if not node.buffer:
                continue
            table = archive.build_node(node)['table']
            for key in {archive.events[p][1] for p in node.buffer}:
                honest = json.loads(archive.prove(count, key))
                # This must be the first positive buffer for this query.
                if honest[4][-1][1] != 'buffer' or honest[4][-1][0] != archive.build_node(node)['header']:
                    continue
                selected = table.slot(key)
                for position, owner, *_ in archive.events[:count]:
                    if owner == key or table.slot(owner) != selected:
                        continue
                    in_time = node.lower < position <= node.upper
                    in_prefix = archive.model.matches(owner, node.depth, node.prefix)
                    kind = ('outside_time' if not in_time and in_prefix else
                            'wrong_prefix' if in_time and not in_prefix else None)
                    if kind is None or kind in found:
                        continue
                    negative = ['collision', table.open(key), archive.source_open(count, position), table.open(owner)]
                    # These two physical facts alone would give a false absence.
                    assert wire.checked_source(profile, count, source, negative[2]) == archive.events[position]
                    assert wire.checked_slot(profile, table.descriptor, key, negative[1]) == wire.checked_slot(profile, table.descriptor, owner, negative[3])
                    forged = archive.prove(count, key, {id(node): negative})
                    assert json.loads(forged)[5] != honest[5]
                    assert not wire.verify_latest(profile, cp, key, forged)[0]
                    cases['rejected_genuine_source_'+kind] += 1
                    found[kind] = dict(count=count, depth=node.depth, prefix=node.prefix,
                                       lower=node.lower, upper=node.upper, owner_position=position,
                                       query_key=key, owner_key=owner, selected_vertex=selected[0])
                if len(found) == 2:
                    return found
    raise AssertionError('required boundary attack fixtures not found')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', type=Path, default=HERE/'radix-buffer-wire-evidence.json')
    args = parser.parse_args()
    names = ['check_radix_buffer_wire.py', 'radix_buffer_wire.py', 'check_small_radix_tradeoff.py',
             'check_radix_buffer_cost.py', 'check_buffered_trie_cost.py', 'check_radix_select_phases.py']
    fingerprints = {str((HERE/name).relative_to(REPO)): hashlib.sha256((HERE/name).read_bytes()).hexdigest() for name in names}
    result = dict(kind='small-radix-buffer-detached-hash-relation-diagnostic', passed=False,
                  sources_sha256=fingerprints,
                  scope='Actual SHA-256 table/block/child/source/buffer openings and detached canonical JSON verifier, conditional on authenticated semantically replayed original checkpoints',
                  limits='Reference snapshots/source caches are not compact archives; fixture seeds are deterministic; no raw projection, signatures, independent certification, constant-time select, quantum security estimate or performance claim',
                  comparison='Latest/full-history answers are compared with an independent literal scan of the original source prefix')
    cases = Counter()
    try:
        exhaustive(cases)
        result['patterns'] = patterns(cases)
        result['boundary_attacks'] = boundary_attacks(cases)
        for name, expected in fingerprints.items():
            assert hashlib.sha256((REPO/name).read_bytes()).hexdigest() == expected
        for required in ('exclusion_empty', 'exclusion_free', 'exclusion_collision', 'terminal_buffer',
                         'terminal_leaf', 'older_in_positive_buffer', 'rejected_genuine_source_outside_time',
                         'rejected_genuine_source_wrong_prefix'):
            assert cases[required] > 0
        assert max(row['max_table_blocks'] for row in result['patterns']) > 1
        result['passed'] = True
    except BaseException as error:
        result['failure'] = dict(type=type(error).__name__, message=str(error))
        raise
    finally:
        result['cases'] = dict(sorted(cases.items()))
        args.evidence.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(dict(passed=True, cases=result['cases'], patterns=len(result['patterns']),
                          boundary_attacks=result['boundary_attacks'], evidence=str(args.evidence))))


if __name__ == '__main__':
    main()
