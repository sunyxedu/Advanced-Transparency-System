"""Seekable literal, parent-edge and component-potential banks on the unchanged VIndex child graph."""

from collections import Counter
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from packed_digit_runs import require
from vindex_dated_storage import _Sections, _packed, _rank, _write


MAGIC = b'VIparent'
ZERO = bytes(32)


def xor(a, b):
    return (int.from_bytes(a, 'little') ^ int.from_bytes(b, 'little')).to_bytes(32, 'little')


def present(table, section, i):
    """Return the bit and inclusive rank using one small rank-record access."""
    at, _, n, p, d = table.tables[section]
    require(0 <= i < n, 'invalid original parent-word index')
    block, k = divmod(i, 8*d)
    row = table.take(at+block*(p+d), p+d)
    bits = int.from_bytes(row[p:], 'little')
    return bool(bits >> k & 1), int.from_bytes(row[:p], 'little')+(bits & ((1 << (k+1))-1)).bit_count()


def factor(pairs, proper_count=None):
    """Return a representative per proper vertex, choosing public zero in its component."""
    j = len(pairs) if proper_count is None else proper_count
    forest = [-1]*(j+1)

    def find(v):
        while forest[v] >= 0:
            if forest[forest[v]] >= 0:
                forest[v] = forest[forest[v]]
            v = forest[v]
        return v

    for a, b in pairs:
        x, y = find(min(a, j)), find(min(b, j))
        if x != y:
            if forest[x] > forest[y]:
                x, y = y, x
            forest[x] += forest[y]
            forest[y] = x
    representative = {find(j): j}
    return [representative.setdefault(find(i), i) for i in range(j+1)]


def chronological(plan):
    """Count simultaneous first exposed proper siblings and mergers of previously distinct gauges."""
    j = plan.branch_rows
    pins = {i-1 for i in plan.root_ids if 0 < i <= j}
    forest = {i: j for i in pins | {j}}
    def find(i):
        while forest[i] != i:
            forest[i] = forest[forest[i]]
            i = forest[i]
        return i
    events = [[] for _ in range(plan.epochs+1)]
    for site, start in enumerate(plan.branch_starts):
        for parent, t in enumerate(plan.site_epochs[site], start):
            events[t].append((parent, start))
    counts = Counter()
    for batch in events:
        new_endpoints = set()
        for p, _ in batch:
            for child in plan.pairs[p]:
                if child < j and child not in forest:
                    require(child not in new_endpoints, 'new proper child has two parents at one native release')
                    new_endpoints.add(child)
        for p, start in batch:
            left, right = plan.pairs[p]
            a, b = min(left,j), min(right,j)
            if a not in forest and b not in forest:
                require(a != b, 'two identical hidden native children')
                counts['simultaneous_new_pairs'] += 1
            elif a in forest and b in forest and find(a) != find(b):
                counts['merges'] += 1
                if j in (a,b):
                    counts['merge_with_primitive_zero'] += 1
                elif j in (find(a),find(b)):
                    counts['merge_with_known_component'] += 1
                else:
                    counts['merge_between_unanchored_components'] += 1
                if p == start:
                    counts['merge_at_parent_birth'] += 1
                elif any(plan.site_of[x] != plan.site_of[y] for x,y in zip(plan.pairs[p-1],plan.pairs[p],strict=True)):
                    counts['merge_at_structural_change'] += 1
                else:
                    counts['merge_at_unchanged_sites'] += 1
            forest.setdefault(a,a)
            forest.setdefault(b,b)
            x, y = find(a), find(b)
            if x == j:
                forest[y] = x
            else:
                forest[x] = y
    v = len(forest)-len(pins)-1
    unanchored = len({find(i) for i in forest})-1
    require(unanchored == counts['simultaneous_new_pairs']-counts['merges'], 'incorrect gauge-merger accounting')
    counts.update(nonpublic_used_vertices=v, nonpublic_components=unanchored,
                  seed_disclosure_bound=v-counts['simultaneous_new_pairs'], conditional_incidence_rank=v-unanchored)
    return dict(counts)


def build(plan, folder):
    """The address structures accompany the charged SHA-sized words. No DSU is needed by the reader."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    j = plan.branch_rows
    labels = [*plan.hashes[:j], ZERO]
    reps = factor(plan.pairs)
    keys = [tuple(sorted((min(a, j), min(b, j)))) for a, b in plan.pairs]
    needed = {i for key in keys for i in key if i < j}
    layouts = {}

    def write(kind, sections, words):
        data = b''.join(words)
        with NamedTemporaryFile(dir=folder, prefix='.'+kind+'.', delete=False) as out:
            temp = Path(out.name)
        try:
            disk = _write(temp, MAGIC, [plan.identity, j, kind], {**sections, 'words': (data, [])})
            os.replace(temp, folder/kind)
        finally:
            temp.unlink(missing_ok=True)
        layouts[kind] = dict(bytes=sum(disk.values()), words=len(data)//32, sections=disk)

    included = bytearray(i in needed for i in range(j))
    write('literal', {'admit': _rank(included)}, (labels[i] for i in range(j) if included[i]))
    keep = bytearray(i != reps[i] for i in range(j))
    write('potential', {'admit': _rank(keep)}, (xor(labels[i], labels[reps[i]]) for i in range(j) if keep[i]))
    starts = bytearray(not i or keys[i] != keys[i-1] for i in range(j))
    runs = [keys[i] for i in range(j) if starts[i]]
    nonzero = bytearray(a != b for a, b in runs)
    shared = {'starts': _rank(starts), 'nonzero': _rank(nonzero)}
    words = []
    first = bytearray()
    aliases = []
    position = {}
    for a, b in runs:
        if a == b:
            continue
        key = (a, b)
        first.append(key not in position)
        if key in position:
            aliases.append(position[key])
        else:
            position[key] = len(words)
            words.append(xor(labels[a], labels[b]))
    write('parent-runs', shared, (xor(labels[a], labels[b]) for a, b in runs if a != b))
    write('parent-unique', {**shared, 'first': _rank(first), 'aliases': _packed(aliases)}, words)
    roots = {i-1 for i in plan.root_ids if 0 < i <= j}
    known = Counter(reps[i] for i in roots | {j})
    count = len(set(reps))
    require(layouts['potential']['words'] == j+1-count, 'incorrect generic incidence rank')
    return dict(versions=j, leaf_versions=len(plan.hashes)-j, components=count, rank=j+1-count,
                zero_component=sum(rep == j for rep in reps), isolated_unused=j-len(needed),
                needed_literals=len(needed), unique_nonzero_edges=len(words),
                distinct_observed_edge_words=len(set(words)), nontrivial_edges_equal_to_zero=words.count(ZERO),
                earlier_pins_used_as_children=len(roots & needed),
                conditional_rank_saving_from_all_pins=sum(max(0, k-1) for k in known.values()),
                chronology=chronological(plan), layouts=layouts)


class Bank:
    def __init__(self, filename, expected_identity):
        self.table = _Sections(filename, (MAGIC,), mapped=True, meter=False)
        try:
            identity, self.j, self.kind = self.table.config
            require(identity == expected_identity, 'parent labels for different original roots')
            require(self.kind in ('literal','potential','parent-runs','parent-unique'), 'invalid parent archive type')
        except BaseException:
            self.table.close()
            raise
        self.word_reads = self.word_xors = 0

    def close(self):
        self.table.close()

    def _word(self, ordinal):
        self.word_reads += 1
        return self.table.digest('words', ordinal)

    def _vertex(self, i):
        if i >= self.j:
            return None
        held, n = present(self.table, 'admit', i)
        return self._word(n-1) if held else None

    def literal(self, i):
        require(self.kind == 'literal', 'wrong native word policy')
        value = self._vertex(i)
        require(value is not None, 'unretained native literal child')
        return value

    def edge(self, parent, a, b):
        require(0 <= parent < self.j and min(a, b) >= 0 and self.kind != 'literal', 'invalid native parent')
        if a == b or min(a, b) >= self.j:
            return ZERO
        if self.kind == 'potential':
            left, right = self._vertex(a), self._vertex(b)
            if left is None:
                return right if right is not None else ZERO
            if right is None:
                return left
            self.word_xors += 1
            return xor(left, right)
        _, run = present(self.table, 'starts', parent)
        held, n = present(self.table, 'nonzero', run-1)
        if not held:
            return ZERO
        if self.kind == 'parent-runs':
            return self._word(n-1)
        fresh, count = present(self.table, 'first', n-1)
        k = count-1 if fresh else self.table.number('aliases', n-count-1)
        return self._word(k)
