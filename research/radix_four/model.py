"""Delayed trees with a fixed low radix and binary upper levels.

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
spec = importlib.util.spec_from_file_location('wide_radix_prior', HERE.parent/'radix_delayed/model.py')
prior = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = prior
spec.loader.exec_module(prior)


def branch_blocks(arity):
    assert 2 <= arity <= 16
    return (1+48*arity+17+127)//128


@dataclass(frozen=True)
class Profile:
    low_radix: int
    low_levels: int

    def __post_init__(self):
        assert 2 <= self.low_radix <= 16 and self.low_levels >= 0

    def arity(self, height):
        assert height >= 1
        return self.low_radix if height <= self.low_levels else 2

    def width(self, height):
        assert height >= 0
        low = min(height,self.low_levels)
        return self.low_radix**low * 2**(height-low)

    def delay(self, height):
        assert height >= 1
        b,low = self.low_radix,self.low_levels
        if height <= low+1:
            return (b**(height-1)-1)//(b-1)
        block = b**low
        offset = ((b-2)*block+1)//(b-1)
        return self.width(height-1)-offset

    def completed(self, n, height):
        assert n >= 0 and height >= 0
        return n if height == 0 else max(0,(n-self.delay(height))//self.width(height))

    def count(self, n, height):
        return self.completed(n,height)-self.arity(height+1)*self.completed(n,height+1)

    def leading_hashes(self):
        b,W = self.low_radix,self.low_radix**self.low_levels
        return 1+Fraction(W-1,(b-1)*W)+Fraction(1,W)

    def leading_branch_blocks(self):
        b,W = self.low_radix,self.low_radix**self.low_levels
        return branch_blocks(b)*Fraction(W-1,(b-1)*W)+Fraction(1,W)

    def retained_hashes(self, n):
        total,height = n,1
        while self.completed(n,height):
            total += self.completed(n,height)
            height += 1
        return total

    def event(self, n):
        assert n >= 1
        for height in range(1,self.low_levels+1):
            width,delay = self.width(height),self.delay(height)
            if n >= width+delay and n % width == delay:
                return height
        b,block = self.low_radix,self.low_radix**self.low_levels
        shifted = n+((b-2)*block+1)//(b-1)
        if shifted % block:
            return None
        quotient = shifted//block
        height = self.low_levels+1+(quotient & -quotient).bit_length()-1
        return height if n >= self.width(height)+self.delay(height) else None

    def recency_height(self, recency):
        assert recency >= 1
        height = 0
        while self.delay(height+1) <= recency-1:
            height += 1
        return height

    def bottom_siblings(self, height):
        return height+(self.low_radix-2)*min(height,self.low_levels)

    def bottom_blocks(self, height):
        return height+(branch_blocks(self.low_radix)-1)*min(height,self.low_levels)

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
    assert 2 <= len(nodes) <= 16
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


KINDS = ('flat','nested','nested8','buffered')


def root(n, profile, kind='nested'):
    assert kind in KINDS
    mode,limit = ('flat' if kind == 'flat' else 'nested'),(8 if kind == 'nested8' else 0)
    groups = [bag(group,mode,limit) for group in partition(peaks(n,profile))]
    if kind == 'buffered' and len(groups) > 1:
        return join((bag(groups[:-1],mode,limit),groups[-1]))
    return bag(groups,mode,limit)


def profile_path(node, index):
    assert node.start <= index < node.start+node.size
    siblings = branches = blocks = 0
    while node.height is None:
        children = node.children()
        siblings += len(children)-1
        branches += 1
        blocks += branch_blocks(len(children))
        node = next(x for x in children if x.start <= index < x.start+x.size)
    return (siblings+node.profile.bottom_siblings(node.height),branches+node.height,
            blocks+node.profile.bottom_blocks(node.height))


def path_totals(node):
    if node.height is not None:
        return (node.size*node.profile.bottom_siblings(node.height),node.size*node.height,
                node.size*node.profile.bottom_blocks(node.height))
    children = node.children()
    values = [path_totals(x) for x in children]
    return (sum(x[0] for x in values)+(len(children)-1)*node.size,
            sum(x[1] for x in values)+node.size,
            sum(x[2] for x in values)+branch_blocks(len(children))*node.size)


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
    assert high <= profile.low_radix+1
    assert len(remnants) <= 2*profile.low_radix*threshold+2*profile.low_radix
    return {'height_threshold': threshold, 'long_inner_prefixes': long_prefixes,
            'remaining_mountains': len(remnants), 'remaining_high_mountains': high}
