"""Decide what genuine per-key counts determine about a finite observer of the emitted rows."""

from collections import deque
from dataclasses import dataclass
from functools import cached_property
from itertools import product
from math import prod


def checked(ok, message):
    if not ok:
        raise ValueError(message)


def _path(parent, node):
    result = []
    while parent[node] is not None:
        node, letter = parent[node]
        result.append(letter)
    return tuple(reversed(result))


@dataclass(frozen=True)
class Projected:
    """A query over named columns of a shared posting proof; other keys are unrestricted."""

    machine: 'Observer'
    columns: tuple[int, ...]

    def resolve(self, count):
        checked(len(self.columns)==self.machine.keys and len(set(self.columns))==len(self.columns)
                and all(type(i) is int and 0<=i<count for i in self.columns), 'invalid observer column projection')
        return self.machine,self.columns


@dataclass(frozen=True)
class Observer:
    """A total Moore automaton. A letter is the simultaneous subset of the named keys at one position."""

    step: tuple[tuple[int, ...], ...]
    value: tuple[int, ...]

    def __post_init__(self):
        checked(self.step and len(self.step) == len(self.value), 'missing states or observations')
        alphabet = len(self.step[0])
        checked(alphabet > 0 and alphabet & (alphabet - 1) == 0, 'rows need the full subset alphabet')
        checked(all(len(row) == alphabet and all(type(q) is int and 0 <= q < len(self.step) for q in row)
                    for row in self.step), 'bad total transition table')

    @property
    def keys(self):
        return (len(self.step[0]) - 1).bit_length()

    def resolve(self, count):
        checked(self.keys==count, 'unbound observer column')
        return self,tuple(range(count))

    def run(self, letters, initial=0):
        q = initial
        for a in letters:
            q = self.step[q][a]
        return q

    def minimized(self):
        order = [0]
        present = {0}
        for q in order:
            for z in self.step[q]:
                if z not in present:
                    present.add(z)
                    order.append(z)
        part = dict.fromkeys(order, 0)
        while True:
            classes, new = {}, {}
            for q in order:
                signature = self.value[q], tuple(part[z] for z in self.step[q])
                new[q] = classes.setdefault(signature, len(classes))
            if new == part:
                break
            part = new
        representatives = dict((part[q], q) for q in reversed(order))
        chosen = [representatives[i] for i in range(len(representatives))]
        return Observer(tuple(tuple(part[z] for z in self.step[q]) for q in chosen),
                        tuple(self.value[q] for q in chosen))

    @cached_property
    def failed_pair(self):
        """Use on a minimized observer to characterize pointwise sufficiency of its margins."""
        states = range(len(self.step))
        alphabet = range(len(self.step[0]))
        if len({self.step[q][0] for q in states}) == len(self.step):
            # Cancel the bijective empty-row update. All composite symbols must be products
            # of commuting singleton updates, corrected by one inverse empty step per extra bit.
            units = [1 << i for i in range(self.keys)]
            pairs = [(0, b) for b in units] + [(a, b) for a in units for b in units]
            pairs.extend((a ^ (a & -a), a & -a) for a in alphabet if a)
        else:
            pairs = product(alphabet, repeat=2)
        for a, b in pairs:
            for q in states:
                if self.step[self.step[q][a]][b] != self.step[self.step[q][a | b]][a & b]:
                    return q, a, b
        return None

    def counterexample(self):
        machine = self.minimized()
        if machine.failed_pair is None:
            return None
        q, a, b = machine.failed_pair
        parent, queue = {0: None}, deque([0])
        while q not in parent:
            x = queue.popleft()
            for letter, y in enumerate(machine.step[x]):
                if y not in parent:
                    parent[y] = x, letter
                    queue.append(y)
        prefix = _path(parent, q)
        root = (machine.run((a, b), q), machine.run((a | b, a & b), q))
        parent, queue = {root: None}, deque([root])
        while queue:
            x, y = queue.popleft()
            if machine.value[x] != machine.value[y]:
                suffix = _path(parent, (x, y))
                return prefix + (a, b) + suffix, prefix + (a | b, a & b) + suffix
            for letter, pair in enumerate(zip(machine.step[x], machine.step[y], strict=True)):
                if pair not in parent:
                    parent[pair] = (x, y), letter
                    queue.append(pair)
        raise AssertionError('different minimized states must have a distinguishing continuation')

    def _jump(self, active, letter, repetitions):
        function = [row[letter] for row in self.step]
        while repetitions:
            if repetitions & 1:
                active = {function[q] for q in active}
            repetitions >>= 1
            if repetitions:
                function = [function[z] for z in function]
        return active

    def _aligned(self, length, counts, active):
        previous = 0
        for stop in sorted({length, *counts}):
            if stop > previous:
                letter = sum(1 << i for i, c in enumerate(counts) if c >= stop)
                active = self._jump(active, letter, stop - previous)
                previous = stop
        return active

    def possible(self, length, counts, active=None, *, cells=None):
        """All attainable exit states, independently rearranging the true count in every column.

        A resource limit asks the caller to refine its evidence. No possible outcome is discarded.
        """
        checked(type(length) is int and length >= 0 and len(counts) == self.keys and
                all(type(c) is int and 0 <= c <= length for c in counts), 'invalid column margins')
        active = {0} if active is None else set(active)
        checked(active and all(type(q) is int and 0 <= q < len(self.step) for q in active), 'invalid entry states')
        varying = [i for i, c in enumerate(counts) if 0 < c < length]
        if not varying or self.failed_pair is None:
            return self._aligned(length, counts, active)
        limits = tuple(min(counts[i], length - counts[i]) for i in varying)
        if cells is not None and prod(x + 1 for x in limits) > cells:
            raise OverflowError('span needs more cells or a finer authenticated time partition')
        base = sum(1 << i for i,c in enumerate(counts) if 2 * c > length)
        zero = (0,) * len(varying)
        letters = {}
        for bits in product((0, 1), repeat=len(varying)):
            flips = sum(b << i for b,i in zip(bits, varying, strict=True))
            letters[bits] = tuple(row[base ^ flips] for row in self.step)
        if all(q == z for q,z in enumerate(letters[zero])):
            # A zero-change row is a no-op. Shortest nonzero runs can be padded to length exactly L.
            cost = {zero: {q: 0 for q in active}}
            for coordinate in product(*(range(x+1) for x in limits)):
                if coordinate == zero:
                    continue
                target = {}
                for bits, fun in letters.items():
                    if bits == zero or any(b > x for b,x in zip(bits, coordinate)):
                        continue
                    prev = tuple(x-b for x,b in zip(coordinate,bits))
                    for q, used in cost[prev].items():
                        if used < length:
                            z = fun[q]
                            target[z] = min(target.get(z, length+1), used+1)
                cost[coordinate] = target
            return set(cost[limits])
        # Polynomial coefficients are Boolean transition relations. Truncation is exact
        # because every exponent counts a nonnegative number of discrepancies from 'base'.
        size = len(self.step)
        power = {v: tuple(1 << q for q in fun) for v,fun in letters.items()}
        accumulated = {zero: tuple(1 << q for q in range(size))}
        while length:
            if length & 1:
                accumulated = _multiply(accumulated, power, limits, size)
            length >>= 1
            if length:
                power = _multiply(power, power, limits, size)
        relation = accumulated[limits]
        return {z for z in range(size) if any(relation[q] & (1 << z) for q in active)}


def _multiply(left, right, limits, size):
    result = {}
    for u, a in left.items():
        for v, b in right.items():
            w = tuple(x+y for x,y in zip(u,v))
            if any(x>limit for x,limit in zip(w,limits)):
                continue
            matrix = result.setdefault(w, [0] * size)
            for i, mask in enumerate(a):
                while mask:
                    bit = mask & -mask
                    matrix[i] |= b[bit.bit_length()-1]
                    mask ^= bit
    return result
