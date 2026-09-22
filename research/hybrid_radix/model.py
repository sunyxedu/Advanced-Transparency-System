"""Delayed trees with a fixed ternary prefix and binary upper levels.

Exact symbolic trees and operation counts. No cryptographic timings or
novelty claim follow from this diagnostic. Existing experiments are imported
as independent topology comparators and are not modified.
"""
from dataclasses import dataclass
from fractions import Fraction
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('hybrid_prior', HERE.parent/'radix_delayed/model.py')
prior = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = prior
spec.loader.exec_module(prior)


@dataclass(frozen=True)
class Profile:
    ternary_levels: int

    def __post_init__(self):
        assert self.ternary_levels >= 0

    def arity(self, height):
        assert height >= 1
        return 3 if height <= self.ternary_levels else 2

    def width(self, height):
        assert height >= 0
        low = min(height, self.ternary_levels)
        return 3**low * 2**(height-low)

    def delay(self, height):
        assert height >= 1
        low = self.ternary_levels
        if height <= low+1:
            return (3**(height-1)-1)//2
        block = 3**low
        return self.width(height-1)-(block+1)//2

    def completed(self, n, height):
        assert n >= 0 and height >= 0
        return n if height == 0 else max(0, (n-self.delay(height))//self.width(height))

    def count(self, n, height):
        return self.completed(n, height)-self.arity(height+1)*self.completed(n, height+1)

    def leading_hashes(self):
        return Fraction(3, 2)+Fraction(1, 2*3**self.ternary_levels)

    def retained_hashes(self, n):
        total, height = n, 1
        while self.completed(n, height):
            total += self.completed(n, height)
            height += 1
        return total

    def event(self, n):
        """O(L) low-level checks plus one high-level trailing-zero lookup."""
        assert n >= 1
        low = self.ternary_levels
        for height in range(1, low+1):
            width, delay = self.width(height), self.delay(height)
            if n >= width+delay and n % width == delay:
                return height
        block = 3**low
        shifted = n+(block+1)//2
        if shifted % block:
            return None
        quotient = shifted//block
        valuation = (quotient & -quotient).bit_length()-1
        height = low+1+valuation
        return height if n >= self.width(height)+self.delay(height) else None

    def recency_height(self, recency):
        assert recency >= 1
        height = 0
        while self.delay(height+1) <= recency-1:
            height += 1
        return height

    def bottom_siblings(self, height):
        return height+min(height, self.ternary_levels)

    def increment_height(self, increment):
        assert increment >= 1
        height = 2
        while self.width(height-1) <= increment:
            height += 1
        return height


@dataclass(frozen=True)
class Node:
    start: int
    size: int
    profile: Profile
    height: int | None
    kids: tuple = ()

    def children(self):
        assert self.size > 1
        if self.height is None:
            return self.kids
        width = self.profile.width(self.height-1)
        return tuple(perfect(self.start+j*width, self.height-1, self.profile)
                     for j in range(self.profile.arity(self.height)))


def perfect(start, height, profile):
    return Node(start, profile.width(height), profile, height)


def join(nodes):
    assert len(nodes) in (2, 3)
    assert all(x.profile == nodes[0].profile for x in nodes)
    assert all(x.start+x.size == y.start for x, y in zip(nodes, nodes[1:]))
    profile, height = nodes[0].profile, nodes[0].height
    if height is not None and len(nodes) == profile.arity(height+1) and all(x.height == height for x in nodes):
        return perfect(nodes[0].start, height+1, profile)
    return Node(nodes[0].start, sum(x.size for x in nodes), profile, None, tuple(nodes))


def fold(nodes):
    value = nodes[0]
    for node in nodes[1:]:
        value = join((value, node))
    return value


def bag(nodes, mode, flat_limit):
    assert nodes and mode in ('flat', 'nested')
    if mode == 'flat' or len(nodes) <= flat_limit:
        return fold(nodes)
    def substitute(node):
        if node.size == 1:
            return nodes[node.start]
        return join(tuple(substitute(x) for x in node.children()))
    return substitute(prior.meta_shape(len(nodes)))


def peaks(n, profile):
    assert n > 0
    counts, height = [], 0
    while profile.completed(n, height):
        count = profile.count(n, height)
        assert 0 <= count <= profile.arity(height+1)
        counts.append(count)
        height += 1
    start, result = 0, []
    for height in reversed(range(len(counts))):
        for _ in range(counts[height]):
            result.append(perfect(start, height, profile))
            start += profile.width(height)
    assert start == n
    return result


def partition(nodes):
    result, current, run = [], [nodes[0]], 1
    for left, right in zip(nodes, nodes[1:]):
        gap = left.height-right.height
        assert 0 <= gap <= 2
        if gap == 2 or run == left.profile.arity(left.height+1):
            result.append(current)
            current = []
        current.append(right)
        run = run+1 if gap == 0 else 1
    result.append(current)
    return result


def root(n, profile, mode='nested', flat_limit=8):
    return bag([bag(group, mode, flat_limit) for group in partition(peaks(n, profile))], mode, flat_limit)


def profile_path(node, index):
    assert node.start <= index < node.start+node.size
    siblings = branches = 0
    while node.height is None:
        children = node.children()
        siblings += len(children)-1
        branches += 1
        node = next(x for x in children if x.start <= index < x.start+x.size)
    return siblings+node.profile.bottom_siblings(node.height), branches+node.height


def path_totals(node):
    if node.height is not None:
        return node.size*node.profile.bottom_siblings(node.height), node.size*node.height
    children = node.children()
    values = [path_totals(x) for x in children]
    return (sum(x[0] for x in values)+(len(children)-1)*node.size,
            sum(x[1] for x in values)+node.size)


def common_cut(old, new):
    assert old.start == new.start == 0 and old.size < new.size and old.profile == new.profile
    a, b, result, splits = [old], [new], [], 0
    while a:
        x, y = a[-1], b[-1]
        assert x.start == y.start
        if x == y:
            a.pop()
            b.pop()
            result.append(x)
        else:
            stack = a if x.size >= y.size else b
            stack.extend(reversed(stack.pop().children()))
            splits += 1
    prefix = len(result)
    result.extend(reversed(b))
    assert sum(x.size for x in result[:prefix]) == old.size
    assert sum(x.size for x in result) == new.size
    return result, prefix, splits


def common_prefix(a, b):
    length = 0
    while length < min(len(a), len(b)) and a[length] == b[length]:
        length += 1
    return length


def decomposition(m, n, profile):
    old, new = partition(peaks(m, profile)), partition(peaks(n, profile))
    threshold = profile.increment_height(n-m)
    unchanged = common_prefix(old, new)
    new_peaks = {node for group in new for node in group}
    unmatched = {group[0]: group for group in new[unchanged:]}
    remnants, long_prefixes = [], 0
    for group in old[unchanged:]:
        other = unmatched.pop(group[0], [])
        kept = common_prefix(group, other)
        assert all(node not in new_peaks for node in group[kept:])
        if any(node.height >= threshold for node in group[:kept]):
            long_prefixes += 1
        remnants.extend(group[kept:])
        remnants.extend(other[kept:])
    for group in unmatched.values():
        remnants.extend(group)
    high = sum(node.height >= threshold for node in remnants)
    assert long_prefixes <= 2
    assert high <= 4
    assert len(remnants) <= 6*threshold+4
    return {'height_threshold': threshold, 'long_inner_prefixes': long_prefixes,
            'remaining_mountains': len(remnants), 'remaining_high_mountains': high}
