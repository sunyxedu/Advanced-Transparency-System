#!/usr/bin/env python3
"""Typed Merkle coin-prefix diagnostic, not a deployed coin or log protocol.

Run with Python 3.10+: python3 research/coin_prefix_archive/check.py
Only standard-library code is used. The deterministic sampler is a fixture.
No timing, random-sampling security or complete-log security claim is made.
"""

from dataclasses import dataclass, replace
from hashlib import sha256
import json
import random


@dataclass(frozen=True)
class Spec:
    tag: bytes
    kind: str
    bits: int
    count: int


@dataclass(frozen=True)
class Header:
    spec: Spec
    root: bytes


@dataclass(frozen=True)
class Opening:
    mode: str
    used: int
    values: tuple[int, ...]
    suffix: tuple[bytes, ...]


def pool_id(spec):
    if (not isinstance(spec.tag, bytes) or not 0 < len(spec.tag) < 65536
            or spec.kind not in ('walk', 'seed')
            or type(spec.bits) is not int or not 0 < spec.bits < 65536
            or type(spec.count) is not int or not 0 <= spec.count < 1 << 64
            or (spec.kind == 'walk' and spec.bits != 2)):
        raise ValueError('invalid pool specification')
    fields = len(spec.tag).to_bytes(2, 'big') + spec.tag
    fields += bytes([spec.kind == 'seed']) + spec.bits.to_bytes(2, 'big')
    fields += spec.count.to_bytes(8, 'big')
    return sha256(b'coin-pool-v1\0' + fields).digest()


def valid_value(spec, value):
    return (type(value) is int and 0 <= value < 1 << spec.bits
            and (spec.kind != 'seed' or value & 1 == 1))


def leaf(pid, spec, position, value):
    return sha256(b'L' + pid + position.to_bytes(8, 'big')
                  + value.to_bytes((spec.bits + 7) // 8, 'big')).digest()


def branch(pid, start, length, left, right):
    return sha256(b'I' + pid + start.to_bytes(8, 'big')
                  + length.to_bytes(8, 'big') + left + right).digest()


def wrapped(pid, tree_hash):
    return sha256(b'R' + pid + tree_hash).digest()


def split_size(length):
    return 1 << ((length - 1).bit_length() - 1)


class Tree:
    """Temporary full tree. Release this object only after the worker closes."""

    def __init__(self, spec, values, *, malformed_fixture=False):
        self.pid, self.spec = pool_id(spec), spec
        self.values = tuple(values)
        if len(values) != spec.count:
            raise ValueError('wrong pool length')
        if not malformed_fixture and not all(valid_value(spec, v) for v in values):
            raise ValueError('invalid coin')
        self.nodes = {}

        def build(start, length):
            if length == 0:
                digest = sha256(b'E' + self.pid).digest()
            elif length == 1:
                digest = leaf(self.pid, spec, start, self.values[start])
            else:
                cut = split_size(length)
                digest = branch(self.pid, start, length,
                                build(start, cut), build(start + cut, length - cut))
            self.nodes[start, length] = digest
            return digest

        self.header = Header(spec, wrapped(self.pid, build(0, spec.count)))

    def opening(self, used, mode='prefix'):
        if type(used) is not int or not 0 <= used <= self.spec.count:
            raise ValueError('invalid consumed count')
        if mode == 'full':
            return Opening(mode, used, self.values, ())
        if mode != 'prefix':
            raise ValueError('invalid mode')
        suffix = []

        def visit(start, length):
            if not length:
                return
            if start >= used:
                suffix.append(self.nodes[start, length])
            elif start + length > used:
                cut = split_size(length)
                visit(start, cut)
                visit(start + cut, length - cut)

        visit(0, self.spec.count)
        return Opening(mode, used, self.values[:used], tuple(suffix))

    def smallest(self, used):
        options = [self.opening(used), self.opening(used, 'full')]
        return min(options, key=lambda o: payload_bits(self.spec, o))


def payload_bits(spec, opening):
    """Packed payload only; both modes additionally require typed header/framing."""
    return spec.bits * len(opening.values) + 256 * len(opening.suffix)


def verify(header, opening):
    try:
        spec, pid = header.spec, pool_id(header.spec)
        if not isinstance(header.root, bytes) or len(header.root) != 32:
            return False
        if type(opening.used) is not int or not 0 <= opening.used <= spec.count:
            return False
        if opening.mode == 'full':
            if len(opening.values) != spec.count or opening.suffix:
                return False
        elif opening.mode == 'prefix':
            if len(opening.values) != opening.used:
                return False
        else:
            return False
        if not all(valid_value(spec, value) for value in opening.values):
            return False
        if not all(isinstance(h, bytes) and len(h) == 32 for h in opening.suffix):
            return False
        cursor = 0

        def fold(start, length):
            nonlocal cursor
            if length == 0:
                return sha256(b'E' + pid).digest()
            if start >= len(opening.values):
                digest = opening.suffix[cursor]
                cursor += 1
                return digest
            if length == 1:
                return leaf(pid, spec, start, opening.values[start])
            cut = split_size(length)
            return branch(pid, start, length,
                          fold(start, cut), fold(start + cut, length - cut))

        root = wrapped(pid, fold(0, spec.count))
        return cursor == len(opening.suffix) and root == header.root
    except (ValueError, TypeError, AttributeError, IndexError, OverflowError):
        return False


class Reader:
    """Only a pinned header and its opening; no full tree or future-value oracle."""

    def __init__(self, header, opening):
        if not verify(header, opening):
            raise ValueError('invalid opening')
        self.header, self.opening = header, opening
        self.cursor, self.closed = 0, False

    def take(self, index=None):
        if index is None:
            index = self.cursor
        if (self.closed or type(index) is not int or index != self.cursor
                or index >= len(self.opening.values)):
            raise ValueError('missing or out-of-order coin')
        value = self.opening.values[index]
        self.cursor += 1
        return value

    def close(self):
        if self.closed or self.cursor != self.opening.used:
            raise ValueError('incorrect final consumption claim')
        self.closed = True


def oracle_root(spec, values):
    """Independent iterative stack construction, rather than recursive splitting."""
    pid, stack = pool_id(spec), []
    for i, value in enumerate(values):
        stack.append((i, 1, leaf(pid, spec, i, value)))
        while len(stack) > 1 and stack[-1][1] == stack[-2][1]:
            right, left = stack.pop(), stack.pop()
            stack.append((left[0], left[1] + right[1],
                          branch(pid, left[0], left[1] + right[1], left[2], right[2])))
    while len(stack) > 1:
        right, left = stack.pop(), stack.pop()
        stack.append((left[0], left[1] + right[1],
                      branch(pid, left[0], left[1] + right[1], left[2], right[2])))
    return wrapped(pid, stack[0][2] if stack else sha256(b'E' + pid).digest())


def flip(digest):
    return bytes([digest[0] ^ 1]) + digest[1:]


def main():
    if not __debug__:
        raise RuntimeError('run this assertion diagnostic without -O')
    stats = dict.fromkeys(('pools', 'prefixes', 'verified_forms', 'rejections',
                           'detached_values', 'compact_choices', 'full_choices',
                           'intermediate_pauses', 'hidden_invalid_controls'), 0)

    def rejected(header, opening):
        assert not verify(header, opening)
        stats['rejections'] += 1

    def refused(fn):
        try:
            fn()
        except ValueError:
            stats['rejections'] += 1
        else:
            raise AssertionError('expected refusal')

    rng = random.Random(11122026)
    lengths = [*range(49), 63, 64, 65, 127, 128, 129]
    for kind, bits in (('walk', 2), ('seed', 8), ('seed', 65)):
        for n in lengths:
            spec = Spec(f'fixture/{kind}/{bits}/{n}'.encode(), kind, bits, n)
            values = tuple(rng.getrandbits(bits) | (kind == 'seed') for _ in range(n))
            tree = Tree(spec, values)
            assert tree.header.root == oracle_root(spec, values)
            packets = [(k, tree.opening(k), tree.opening(k, 'full'), tree.smallest(k)) for k in range(n + 1)]
            header = tree.header
            del tree
            for k, compact, full, chosen in packets:
                assert len(compact.suffix) <= 1 + (max(1, n) - 1).bit_length()
                assert payload_bits(spec, chosen) == min(payload_bits(spec, compact), payload_bits(spec, full))
                stats['compact_choices' if chosen.mode == 'prefix' else 'full_choices'] += 1
                for opening in (compact, full, chosen):
                    assert verify(header, opening)
                    stats['verified_forms'] += 1
                reader = Reader(header, compact)
                first = k // 2
                observed = [reader.take() for _ in range(first)]
                assert reader.cursor == first and not reader.closed
                stats['intermediate_pauses'] += 1
                observed.extend(reader.take() for _ in range(k - first))
                assert tuple(observed) == values[:k]
                reader.close()
                refused(reader.take)
                stats['detached_values'] += k
                rejected(replace(header, root=flip(header.root)), compact)
                for bad_spec in (replace(spec, tag=spec.tag + b'/other'), replace(spec, count=n + 1),
                                 replace(spec, bits=bits + 1), replace(spec, kind='other')):
                    rejected(replace(header, spec=bad_spec), compact)
                rejected(header, replace(compact, used=k + 1))
                rejected(header, replace(compact, suffix=compact.suffix + (bytes(32),)))
                if k:
                    changed = compact.values[0] ^ (2 if kind == 'seed' else 1)
                    rejected(header, replace(compact, values=(changed, *compact.values[1:])))
                    refused(Reader(header, compact).close)
                    short = replace(full, used=k - 1)
                    reader = Reader(header, short)
                    for _ in range(k):
                        reader.take()
                    refused(reader.close)
                if compact.suffix:
                    rejected(header, replace(compact, suffix=(flip(compact.suffix[0]), *compact.suffix[1:])))
                    rejected(header, replace(compact, suffix=compact.suffix[:-1]))
                if k < n:
                    reader = Reader(header, compact)
                    for _ in range(k):
                        reader.take()
                    refused(reader.take)
                stats['prefixes'] += 1
            stats['pools'] += 1

    # A hidden invalid seed is deliberately NOT certified as globally valid.
    spec = Spec(b'hidden-invalid-control', 'seed', 8, 3)
    tree = Tree(spec, (1, 2, 3), malformed_fixture=True)
    assert verify(tree.header, tree.opening(1))
    assert not verify(tree.header, tree.opening(2))
    assert not verify(tree.header, tree.opening(1, 'full'))
    stats['hidden_invalid_controls'] += 1
    print(json.dumps({'status': 'passed', 'scope': 'finite prefix binding and detached consumption; no timing or complete log protocol', **stats}, indent=2))


if __name__ == '__main__':
    main()
