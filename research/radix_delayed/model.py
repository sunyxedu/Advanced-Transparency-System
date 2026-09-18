"""Exact delayed-radix tree screen; structural counts are not crypto timings.

Binary delayed mountains and the MMB bagging template are prior art. This
model checks a specified radix extension, using both direct schedules and an
independent loopless Gray-code event generator. It makes no novelty claim.
"""
from __future__ import annotations
from dataclasses import dataclass
from functools import lru_cache
import importlib.util
import json
from pathlib import Path
import random
import sys
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('binary_mmb_prior', HERE/'mmb_reference.py')
prior = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = prior
spec.loader.exec_module(prior)


@dataclass(frozen=True)
class Node:
    start: int
    size: int
    radix: int
    height: int | None
    kids: tuple[Node, ...] = ()

    def children(self):
        assert self.size > 1
        if self.height is None:
            return self.kids
        w = self.size // self.radix
        return tuple(perfect(self.start+j*w, self.height-1, self.radix) for j in range(self.radix))


def perfect(start, height, radix):
    return Node(start, radix**height, radix, height)


def join(nodes):
    assert len(nodes) >= 2
    assert all(x.start+x.size == y.start for x, y in zip(nodes, nodes[1:]))
    b = nodes[0].radix
    assert all(x.radix == b for x in nodes)
    h = nodes[0].height
    if len(nodes) == b and h is not None and all(x.height == h for x in nodes):
        return perfect(nodes[0].start, h+1, b)
    return Node(nodes[0].start, sum(x.size for x in nodes), b, None, tuple(nodes))


def fold(nodes):
    root = nodes[0]
    for node in nodes[1:]:
        root = join((root, node))
    return root


@lru_cache(None)
def meta_shape(n):
    return prior.reference(n)


def meta_root(nodes, flat_limit):
    if len(nodes) <= flat_limit:
        return fold(nodes)
    def substitute(at):
        if at.size == 1:
            return nodes[at.start]
        left, right = at.children()
        return join((substitute(left), substitute(right)))
    return substitute(meta_shape(len(nodes)))


def delay(h, b):
    assert h >= 1 and b >= 2
    return (b**(h-1)-1)//(b-1)


def completed(n, h, b):
    return n if h == 0 else max(0, (n-delay(h, b))//b**h)


def peaks(n, b):
    assert n >= 1
    counts = []
    h = 0
    while completed(n, h, b):
        counts.append(completed(n, h, b)-b*completed(n, h+1, b))
        h += 1
    at, result = 0, []
    for h in reversed(range(len(counts))):
        assert 0 <= counts[h] <= b
        for _ in range(counts[h]):
            result.append(perfect(at, h, b))
            at += b**h
    assert at == n
    return result


def partition(nodes, b):
    result, current = [], [nodes[0]]
    for i, node in enumerate(nodes[1:], 1):
        gap = nodes[i-1].height-node.height
        assert 0 <= gap <= 2
        after_full = i >= b and len({x.height for x in nodes[i-b:i]}) == 1
        if gap == 2 or after_full:
            result.append(current)
            current = []
        current.append(node)
    result.append(current)
    return result


def root(n, b, mode='nested', flat_limit=8):
    groups = partition(peaks(n, b), b)
    bag = fold if mode == 'flat' else lambda x: meta_root(x, flat_limit)
    return bag([bag(group) for group in groups])


def event(n, b):
    z = (b-1)*n+1
    h = 1
    while z % b == 0:
        z //= b
        h += 1
    if z % b != 1 or n < b**h+delay(h, b):
        return None
    return h


class GrayEvents:
    """Loopless reflected-radix Gray transitions yield (valuation, unit digit).

    Arrays are preallocated for the declared finite diagnostic capacity.
    A transition changes one Gray digit and a constant number of focus links.
    """
    def __init__(self, b, digits):
        self.b = b
        self.a = [0]*digits
        self.direction = [1]*digits
        self.focus = list(range(digits+1))
        self.count = 0

    def step(self):
        j = self.focus[0]
        if j >= len(self.a):
            raise OverflowError('declared Gray calendar capacity')
        self.focus[0] = 0
        old_direction = self.direction[j]
        self.a[j] += old_direction
        unit = self.a[j] if old_direction > 0 else self.b-1-self.a[j]
        if self.a[j] in (0, self.b-1):
            self.direction[j] = -old_direction
            self.focus[j] = self.focus[j+1]
            self.focus[j+1] = j+1
        self.count += 1
        return j, unit


def profile_path(node, index):
    hashes = levels = 0
    while node.height is None:
        kids = node.children()
        hashes += len(kids)-1
        levels += 1
        node = next(x for x in kids if x.start <= index < x.start+x.size)
    return hashes + (node.radix-1)*node.height, levels + node.height


def path_totals(node):
    if node.height is not None:
        return node.size*(node.radix-1)*node.height, node.size*node.height
    children = node.children()
    totals = [path_totals(x) for x in children]
    return (sum(x[0] for x in totals)+(len(children)-1)*node.size,
            sum(x[1] for x in totals)+node.size)


def common_cut(old, new):
    assert old.start == new.start == 0 and old.size < new.size
    a, b, out, expanded = [old], [new], [], set()
    while a:
        x, y = a[-1], b[-1]
        assert x.start == y.start
        if x == y:
            out.append(a.pop())
            b.pop()
        else:
            stack = a if x.size >= y.size else b
            node = stack.pop()
            expanded.add(node)
            stack.extend(reversed(node.children()))
    prefix = len(out)
    out.extend(reversed(b))
    assert sum(x.size for x in out[:prefix]) == old.size
    assert sum(x.size for x in out) == new.size
    return out, prefix, expanded


def explicit(node):
    if node.size == 1:
        return node.start
    return tuple(explicit(x) for x in node.children())


class Tests(unittest.TestCase):
    def test_gray_calendar_and_independent_stream(self):
        for b in (2, 3, 4, 5):
            gray = GrayEvents(b, 20)
            self.assertEqual(gray.step(), (0, 1))
            forest = []
            for n in range(1, 8193):
                for _ in range(b-1):
                    valuation, unit = gray.step()
                z = (b-1)*n+1
                self.assertEqual(gray.count, z)
                self.assertEqual(z % b**(valuation+1), unit*b**valuation)
                h = valuation+1
                due = h if unit == 1 and n >= b**h+delay(h, b) else None
                self.assertEqual(due, event(n, b))
                forest.append(perfect(n-1, 0, b))
                if due is not None:
                    start = n-delay(due, b)-b**due
                    j = next(i for i, node in enumerate(forest) if node.start == start)
                    old = forest[j:j+b]
                    self.assertEqual([x.height for x in old], [due-1]*b)
                    forest[j:j+b] = [join(old)]
                self.assertEqual(forest, peaks(n, b))
                groups = partition(forest, b)
                self.assertEqual(sum(len(g) for g in groups), len(forest))

    def test_binary_specialization_and_small_queries(self):
        for n in range(1, 257):
            self.assertEqual(explicit(root(n, 2, 'flat')), prior.explicit_tree(prior.reference(n)))
        for b in (2, 3, 4):
            for n in range(1, 129):
                nodes = peaks(n, b)
                for node in nodes:
                    if node.height:
                        self.assertGreaterEqual(n-node.start-node.size, delay(node.height, b))
                for mode in ('flat', 'nested'):
                    current = root(n, b, mode)
                    totals = tuple(map(sum, zip(*(profile_path(current, i) for i in range(n)))))
                    self.assertEqual(path_totals(current), totals)
                    for m in range(1, n):
                        old = root(m, b, mode)
                        cut, k, expanded = common_cut(old, current)
                        def flatten(t):
                            if t.size == 1:
                                return [t.start]
                            return [i for child in t.children() for i in flatten(child)]
                        self.assertEqual([i for t in cut[:k] for i in flatten(t)], list(range(m)))
                        self.assertEqual([i for t in cut for i in flatten(t)], list(range(n)))


def history_counts(n, b, mode, flat_limit):
    seen = set()
    new_max = 0
    def visit(node):
        if node in seen:
            return
        seen.add(node)
        if node.size > 1:
            for child in node.children():
                visit(child)
    for size in range(1, n+1):
        before = len(seen)
        visit(root(size, b, mode, flat_limit))
        new_max = max(new_max, len(seen)-before)
    final = root(n, b, mode, flat_limit)
    bytes_sum, work_sum = path_totals(final)
    return {'n': n, 'radix': b, 'mode': mode, 'flat_limit': flat_limit,
            'distinct_history_nodes': len(seen), 'maximum_new_history_nodes': new_max,
            'mean_inclusion_siblings': bytes_sum/n, 'mean_inclusion_branches': work_sum/n,
            'tip_siblings': profile_path(final, n-1)[0],
            'one_append_cut': len(common_cut(root(n-1,b,mode,flat_limit), final)[0])}


def report():
    rows = []
    for n in (4096, 65536):
        for b, mode, c in ((2,'flat',8),(2,'nested',0),(2,'nested',8),
                           (3,'flat',8),(3,'nested',0),(3,'nested',8),(4,'nested',8)):
            row = history_counts(n,b,mode,c)
            rows.append(row)
            print(json.dumps(row), flush=True)
    (HERE/'results.json').write_text(json.dumps(rows,indent=2)+'\n')


if __name__ == '__main__':
    if len(sys.argv)>1 and sys.argv[1]=='report':
        report()
    else:
        unittest.main()
