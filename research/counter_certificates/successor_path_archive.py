"""Retain native Merkle paths that hit single- or two-stop demands from independent historical readers."""

from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass

from rank_integer_flow import SparseClosure
from single_successor_index import point_sections


def native_depth(n, start, width):
    """Depth of a real RFC subtree using the perfect peak containing it, or its ragged suffix."""
    if width & (width - 1):
        return start.bit_count()
    height = (n ^ start).bit_length() - 1
    earlier = (n >> (height + 1)).bit_count()
    later = bool(n & ((1 << height) - 1))
    return earlier + later + height - (width.bit_length() - 1)


@dataclass
class Selection:
    points: set
    words: int
    twice_lower: int
    nodes: int
    requirements: int


class PathChoices:
    def __init__(self, sizes, demands):
        self.sizes = sizes = tuple(sizes)
        self.groups = sorted({tuple(sorted(set(group))) for group in demands})
        if any(not 1 <= len(g) <= 2 for g in self.groups):
            raise ValueError('expected one or two native choices per demand')
        self.leaves = {}
        self.parents = []
        self.weights = []
        locations = defaultdict(set)
        for group in self.groups:
            for tree, rank in group:
                if not (0 <= tree < len(sizes) and 0 <= rank < sizes[tree]):
                    raise ValueError('choice outside the native source')
                locations[tree].add(rank)
        for tree, ranks in locations.items():
            self._build(tree, sorted(ranks), 0, len(ranks), None, 0)

    def _build(self, tree, ranks, lo, hi, parent, prior_depth):
        first, last = ranks[lo], ranks[hi - 1]
        height = (first ^ last).bit_length()
        a = (first >> height) << height
        width = min(1 << height, self.sizes[tree] - a)
        depth = native_depth(self.sizes[tree], a, width)
        node = len(self.weights)
        self.weights.append(depth - prior_depth)
        self.parents.append(parent)
        if hi == lo + 1:
            self.leaves[tree, first] = node
            return
        split = bisect_left(ranks, a + (1 << (height - 1)), lo, hi)
        self._build(tree, ranks, lo, split, node, depth)
        self._build(tree, ranks, split, hi, node, depth)

    def cost(self, selected):
        used = set()
        for p in selected:
            i = self.leaves[p]
            while i is not None and i not in used:
                used.add(i)
                i = self.parents[i]
        return sum(self.weights[i] for i in used)

    def solve(self):
        graph = SparseClosure()
        plus = [graph.node(w) for w in self.weights]
        minus = [graph.node(-w) for w in self.weights]
        for i, parent in enumerate(self.parents):
            if parent is not None:
                graph.arcs.extend(((plus[i], plus[parent]), (minus[parent], minus[i])))
        incidence = defaultdict(list)
        for j, group in enumerate(self.groups):
            for p in group:
                incidence[p].append(j)
            u, v = self.leaves[group[0]], self.leaves[group[-1]]
            if u == v:
                graph.fixed.extend(((plus[u], True), (minus[u], False)))
            else:
                graph.arcs.extend(((minus[u], plus[v]), (minus[v], plus[u])))
        value, cut = graph.solve(()) if plus else (0, [])
        lower = value + sum(self.weights)
        fractional = {p: int(cut[plus[i]]) + 1 - int(cut[minus[i]]) for p, i in self.leaves.items()}
        rounded = {p for p, x in fractional.items() if x}

        def prune(order):
            selected = rounded.copy()
            counts = [sum(p in selected for p in group) for group in self.groups]
            for p in order:
                if all(counts[g] > 1 for g in incidence[p]):
                    selected.remove(p)
                    for g in incidence[p]:
                        counts[g] -= 1
            return selected

        ordered = sorted(rounded)
        candidates = [prune(ordered), prune(reversed(ordered)), {g[0] for g in self.groups},
                      {g[-1] for g in self.groups}]
        best = min(candidates, key=lambda s:(self.cost(s), len(s), sorted(s)))
        cost = self.cost(best)
        assert all(any(p in best for p in g) for g in self.groups) and lower <= 2*cost <= 2*lower
        return Selection(best, cost, lower, len(self.parents), len(self.groups))


def needed_words(sizes, points):
    return {(tree,a,w) for tree,i in points for a,w,_ in point_sections(sizes[tree],i)}


def stop(index, key, rank):
    positions = index.by_key[key]
    if rank == len(positions):
        return 1, index.head_id[key]
    return 0, index.occ_id[key,positions[rank]]


def all_demands(index):
    """Cover every old right boundary, every existing key, and all terminal absence gaps."""
    for key, positions in index.by_key.items():
        for i in range(len(positions)):
            yield stop(index,key,i), stop(index,key,i+1)
    for i in range(index.term.count):
        yield ((1,i),)


def session_stops(instance, selected):
    chosen = {}
    for key, bands in instance.mandatory.items():
        previous = []
        for a,b in bands:
            if stop(instance.index,key,b) not in selected:
                b += 1
                if b > len(instance.index.by_key[key]) or stop(instance.index,key,b) not in selected:
                    raise ValueError('archive does not cover requested historical successor')
            if previous and previous[-1][1] >= a:
                previous[-1] = previous[-1][0],max(previous[-1][1],b)
            else:
                previous.append((a,b))
        chosen[key] = previous
    return chosen


class PathTable:
    """Only retained addressable hashes are accessible to the producer after installation."""
    def __init__(self, count, words):
        self.count = count
        self.words = words

    def at(self, count):
        if self.count != count:
            raise ValueError('different certified source length')
        return self

    def subroot(self, a, w):
        return self.words[a,w]


def retain(index, selected):
    hashes = ({}, {})
    original = (index.occ, index.term)
    sizes = tuple(d.count for d in original)
    trees = [d.at(d.count) for d in original]
    for tree,a,w in needed_words(sizes,selected):
        hashes[tree][a,w] = trees[tree].subroot(a,w)
    return tuple(PathTable(n,data) for n,data in zip(sizes,hashes,strict=True))


def dump(selected, tables):
    from compact_snapshot_hash import put_points
    from struct import pack
    data = bytearray(b'SCpath01')
    for kind, table in enumerate(tables):
        ids = sorted(i for t,i in selected if t == kind)
        selectors = put_points(ids) if ids else b''
        data.extend(pack('>QQ',table.count,len(selectors)))
        data.extend(selectors)
    for table in tables:
        for item in sorted(table.words):
            data.extend(table.words[item])
    return bytes(data)


def load(data, expected):
    from compact_snapshot_hash import get_points
    from monotone_graph import Reader
    reader = Reader(data)
    if reader.take(8) != b'SCpath01' or len(expected) != 2:
        raise ValueError('incorrect retained native archive')
    material = set()
    for kind,n in enumerate(expected):
        if reader.number(8) != n:
            raise ValueError('archive has a different source length')
        field = Reader(reader.take(reader.number(8)))
        if field.data:
            ids = get_points(field, min(n,2+len(data)//32), n)
            material.update((kind,i) for i in ids)
        field.done()
    words = ({},{})
    for kind,a,w in sorted(needed_words(expected,material)):
        words[kind][a,w] = reader.take(32)
    reader.done()
    return material, tuple(PathTable(n,d) for n,d in zip(expected,words,strict=True))
