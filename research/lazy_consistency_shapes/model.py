"""Lazy, exact symbolic descriptors for binary belt consistency cuts.

This is an arithmetic diagnostic, not a cryptographic implementation. Keys
are structural descriptions, not probabilistic fingerprints. Nonidentical
keys may describe equal trees; that loses efficiency, never equality safety.
"""
from dataclasses import dataclass
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('lazy_cut_prior', HERE.parent/'radix_delayed/model.py')
prior = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = prior
spec.loader.exec_module(prior)


@dataclass
class Work:
    nodes: int = 0
    splits: int = 0
    selections: int = 0
    selection_steps: int = 0
    comparisons: int = 0


class Layout:
    def __init__(self, n, work):
        assert n > 0
        self.n, self.x, self.work = n, n+1, work
        self.t = self.x.bit_length()-1
        self.cuts = (self.x >> 1) & ~(self.x & (self.x >> 2)) & ((1 << (self.t-1))-1)
        self.ranges = 1+self.cuts.bit_count()

    def tail(self, k):
        assert 0 <= k <= self.t
        mask = (1 << k)-1
        return mask+(self.x & mask)

    def height(self, j):
        assert 0 <= j < self.t
        return j+((self.x >> j) & 1)

    def peak(self, j):
        return self.n-self.tail(j+1), self.n-self.tail(j)

    def height_counts(self, hi, lo):
        assert 0 <= lo <= hi < self.t
        mask = ((1 << (hi+1))-1) ^ ((1 << lo)-1)
        zeros, ones = (~self.x & mask), (self.x & mask) << 1
        return zeros | ones, zeros & ones

    def selected_cut(self, rank):
        assert 1 <= rank < self.ranges
        self.work.selections += 1
        mask, offset = self.cuts, 0
        width = 1 << (mask.bit_length()-1).bit_length()
        while width > 1:
            self.work.selection_steps += 1
            half = width//2
            low = mask & ((1 << half)-1)
            count = low.bit_count()
            if rank <= count:
                mask = low
            else:
                mask >>= half
                offset += half
                rank -= count
            width = half
        assert mask == 1 and rank == 1
        return offset

    def range_boundary(self, a):
        """First peak rank to the right of the first a complete ranges."""
        assert 0 <= a <= self.ranges
        if a == 0:
            return self.t
        if a == self.ranges:
            return 0
        return self.selected_cut(self.ranges-a)+1


class Node:
    def __init__(self, start, end, key, expand, work):
        assert 0 <= start < end
        self.start, self.end, self.key = start, end, key
        self.expand, self.work, self.saved = expand, work, None
        work.nodes += 1

    @property
    def size(self):
        return self.end-self.start

    def children(self):
        assert self.size > 1
        if self.saved is None:
            self.saved = self.expand()
            a, b = self.saved
            assert (a.start, a.end, b.end) == (self.start, b.start, self.end)
        return self.saved


class Factory:
    def __init__(self):
        self.work = Work()

    def physical(self, start, height):
        size = 1 << height
        return Node(start, start+size, ('physical', start, height),
                    lambda: (self.physical(start, height-1),
                             self.physical(start+size//2, height-1)), self.work)

    def join(self, a, b):
        assert a.end == b.start
        if a.key[0] == b.key[0] == 'physical' and a.key[2] == b.key[2]:
            return self.physical(a.start, a.key[2]+1)
        return Node(a.start, b.end, ('join', a.key, b.key), lambda: (a, b), self.work)

    def perfect(self, seq, a, height):
        width = 1 << height
        assert 0 <= a and a+width <= seq.length
        if isinstance(seq, Leaves):
            return self.physical(a, height)
        if height == 0:
            return seq.input(a)
        if height <= 3:
            return self.join(self.perfect(seq, a, height-1),
                             self.perfect(seq, a+width//2, height-1))
        return Node(seq.boundary(a), seq.boundary(a+width),
                    ('meta_perfect', seq.fragment(a, a+width), height),
                    lambda: (self.perfect(seq, a, height-1),
                             self.perfect(seq, a+width//2, height-1)), self.work)

    def range_fold(self, seq, layout, hi, lo):
        assert 0 <= lo <= hi < layout.t
        a, b = layout.n-layout.tail(hi+1), layout.n-layout.tail(lo)
        if hi == lo:
            return self.perfect(seq, a, layout.height(lo))
        if hi == lo+1 and layout.height(hi) == layout.height(lo):
            return self.perfect(seq, a, layout.height(lo)+1)
        def children():
            right_start, _ = layout.peak(lo)
            return (self.range_fold(seq, layout, hi, lo+1),
                    self.perfect(seq, right_start, layout.height(lo)))
        if b-a <= 8:
            return self.join(*children())
        return Node(seq.boundary(a), seq.boundary(b),
                    ('range_fold', seq.fragment(a, b), layout.height_counts(hi, lo)),
                    children, self.work)

    def belt_fold(self, seq, layout, lo):
        assert 0 <= lo < layout.t
        above = layout.cuts & ~((1 << lo)-1)
        hi = (above & -above).bit_length()-1 if above else layout.t-1
        if hi == layout.t-1:
            return self.range_fold(seq, layout, hi, lo)
        b = layout.n-layout.tail(lo)
        def children():
            return (self.belt_fold(seq, layout, hi+1),
                    self.range_fold(seq, layout, hi, lo))
        if b <= 8:
            return self.join(*children())
        return Node(seq.boundary(0), seq.boundary(b),
                    ('belt_fold', seq.fragment(0, b), layout.height_counts(layout.t-1, lo)),
                    children, self.work)

    def flat_fold(self, seq, end):
        assert 0 < end <= seq.length
        if end == 1:
            return seq.input(0)
        def children():
            return self.flat_fold(seq, end-1), seq.input(end-1)
        if end <= 8:
            return self.join(*children())
        return Node(seq.boundary(0), seq.boundary(end),
                    ('flat_fold', seq.fragment(0, end)), children, self.work)

    def bag(self, seq, flat_limit):
        if seq.length <= flat_limit:
            return self.flat_fold(seq, seq.length)
        return self.belt_fold(seq, Layout(seq.length, self.work), 0)

    def root(self, n, mode='nested', flat_limit=8):
        if mode == 'flat':
            return self.bag(Leaves(n, self), 0)
        assert mode == 'nested'
        return self.bag(Ranges(Layout(n, self.work), flat_limit, self), flat_limit)


class Leaves:
    def __init__(self, length, factory):
        self.length, self.factory = length, factory

    def boundary(self, a):
        assert 0 <= a <= self.length
        return a

    def input(self, a):
        assert 0 <= a < self.length
        return self.factory.physical(a, 0)

    def fragment(self, a, b):
        return 'leaves', a, b


class Peaks:
    def __init__(self, layout, hi, lo, factory):
        assert 0 <= lo <= hi < layout.t
        self.layout, self.hi, self.lo, self.factory = layout, hi, lo, factory
        self.length = hi-lo+1

    def boundary(self, a):
        assert 0 <= a <= self.length
        return self.layout.n-self.layout.tail(self.hi+1-a)

    def input(self, a):
        assert 0 <= a < self.length
        return self.factory.physical(self.boundary(a), self.layout.height(self.hi-a))

    def fragment(self, a, b):
        assert 0 <= a < b <= self.length
        return 'peaks', self.boundary(a), self.layout.height_counts(self.hi-a, self.hi-b+1)


class Ranges:
    def __init__(self, layout, flat_limit, factory):
        self.layout, self.flat_limit, self.factory = layout, flat_limit, factory
        self.length = layout.ranges
        self.boundaries = {0: layout.t, self.length: 0}

    def peak_boundary(self, a):
        if a not in self.boundaries:
            self.boundaries[a] = self.layout.range_boundary(a)
        return self.boundaries[a]

    def boundary(self, a):
        return self.layout.n-self.layout.tail(self.peak_boundary(a))

    def input(self, a):
        assert 0 <= a < self.length
        seq = Peaks(self.layout, self.peak_boundary(a)-1,
                    self.peak_boundary(a+1), self.factory)
        return self.factory.bag(seq, self.flat_limit)

    def fragment(self, a, b):
        assert 0 <= a < b <= self.length
        hi, lo = self.peak_boundary(a)-1, self.peak_boundary(b)
        return 'ranges', self.boundary(a), self.layout.height_counts(hi, lo), self.flat_limit


def common_cut(old, new, work):
    assert old.start == new.start == 0 and old.end < new.end
    a, b, cut = [old], [new], []
    while a:
        x, y = a[-1], b[-1]
        assert x.start == y.start
        work.comparisons += 1
        if x.key == y.key:
            assert x.end == y.end
            cut.append(x)
            a.pop()
            b.pop()
        else:
            stack = a if x.size >= y.size else b
            node = stack.pop()
            stack.extend(reversed(node.children()))
            work.splits += 1
    prefix_count = len(cut)
    cut.extend(reversed(b))
    assert sum(x.size for x in cut[:prefix_count]) == old.end
    assert sum(x.size for x in cut) == new.end
    return cut, prefix_count


def cut(m, n, mode='nested', flat_limit=8):
    assert 0 < m < n
    factory = Factory()
    old, new = factory.root(m, mode, flat_limit), factory.root(n, mode, flat_limit)
    nodes, prefix_count = common_cut(old, new, factory.work)
    return nodes, prefix_count, factory.work


def closing_program(root, cut):
    program, at = [], 0
    stack = [(root, False)]
    while stack:
        node, closing = stack.pop()
        if closing:
            program.append(2)
        elif at < len(cut) and node.key == cut[at].key:
            program.append(0)
            at += 1
        else:
            left, right = node.children()
            stack.extend(((node, True), (right, False), (left, False)))
    assert at == len(cut) and len(program) == 2*len(cut)-1
    return program


def plan(m, n, mode='nested', flat_limit=8):
    assert 0 < m < n
    factory = Factory()
    old, new = factory.root(m, mode, flat_limit), factory.root(n, mode, flat_limit)
    nodes, prefix_count = common_cut(old, new, factory.work)
    return (nodes, prefix_count, closing_program(old, nodes[:prefix_count]),
            closing_program(new, nodes), factory.work)
