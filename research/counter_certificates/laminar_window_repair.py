"""Compute the minimum worst-case broadcast for laminar noisy demand windows over a large field."""

from dataclasses import dataclass
from itertools import combinations
from math import comb
from random import Random


@dataclass(frozen=True, order=True)
class Demand:
    lo: int
    hi: int
    erasures: int = 0
    errors: int = 0

    def __post_init__(self):
        if any(type(v) is not int or v < 0 for v in (self.lo, self.hi, self.erasures, self.errors)):
            raise ValueError('endpoints and noise budgets must be nonnegative integers')
        if self.lo > self.hi:
            raise ValueError('reversed interval')

    @property
    def interval(self):
        return self.lo, self.hi

    @property
    def radius(self):
        return min(self.hi - self.lo, self.erasures + 2 * self.errors)


def _merge_costs(previous, child, limit):
    """Convolve exact counts, retaining the number taken from the last child."""
    width = min(limit, len(previous) + len(child) - 2)
    costs = []
    choices = []
    for count in range(width + 1):
        least = max(0, count - len(previous) + 1)
        most = min(count, len(child) - 1)
        cost, take = min((previous[count - i] + child[i], i) for i in range(least, most + 1))
        costs.append(cost)
        choices.append(take)
    return costs, choices


class Plan:
    def __init__(self, size, demands):
        if type(size) is not int or size < 0:
            raise ValueError('invalid source size')
        self.size = size
        self.demands = frozenset(demands)
        self.radii = {}
        for d in self.demands:
            if not isinstance(d, Demand) or d.hi > size:
                raise ValueError('demand outside source')
            if d.lo < d.hi:
                self.radii[d.interval] = max(self.radii.get(d.interval, 0), d.radius)
        self.order = tuple(sorted(self.radii, key=lambda v: (v[0], -v[1])))
        self.children = {v: [] for v in self.order}
        self.roots = []
        stack = []
        limits = {}
        for v in self.order:
            lo, hi = v
            while stack and lo >= stack[-1][1]:
                stack.pop()
            if stack and hi > stack[-1][1]:
                raise ValueError('crossing windows')
            (self.children[stack[-1]] if stack else self.roots).append(v)
            inherited = limits[stack[-1]] if stack else 0
            limits[v] = min(hi - lo, max(inherited, self.radii[v]))
            stack.append(v)

        self.installed = {}
        self._back = {}
        self._target = {}
        profile = {}
        for v in reversed(self.order):
            children = self.children[v]
            free = v[1] - v[0] - sum(hi - lo for lo, hi in children)
            limit = limits[v]
            # Free positions activate no descendant check. Child profiles include
            # the check charge at that child whenever its selected count is positive.
            costs = [0] * (min(free, limit) + 1)
            choices = []
            for child in children:
                costs, back = _merge_costs(costs, profile.pop(child), limit)
                choices.append(back)
            radius = self.radii[v]
            target = max(range(radius + 1), key=lambda k: k - costs[k])
            extra = target - costs[target]
            self.installed[v] = extra
            self._target[v] = target
            self._back[v] = choices
            profile[v] = [0] + [cost + extra for cost in costs[1:]]
        self.total = sum(self.installed.values())

    def clique(self):
        """Source coordinates whose freely varying symbols give a nonlinear converse."""
        selected = []
        pending = [(v, 0) for v in self.roots]
        while pending:
            v, chosen = pending.pop()
            # A child disjoint from its ancestor's witness starts an independent clique.
            count = chosen or self._target[v]
            for child, choice in zip(reversed(self.children[v]), reversed(self._back[v])):
                take = choice[count]
                pending.append((child, take))
                count -= take
            cursor = v[0]
            for lo, hi in self.children[v]:
                take = min(count, lo - cursor)
                selected.extend(range(cursor, cursor + take))
                count -= take
                cursor = hi
            selected.extend(range(cursor, cursor + count))
        return tuple(sorted(selected))

    def field_bounds(self):
        """Sufficient individual-degree threshold and uniform-sampling failure numerator."""
        events = {}
        total_degree = 0
        for (lo, hi), d in self.radii.items():
            if d:
                weight = comb(hi - lo - 1, d - 1)
                events[lo] = events.get(lo, 0) + weight
                events[hi] = events.get(hi, 0) - weight
                total_degree += d * comb(hi - lo, d)
        maximum = active = 0
        for pos in sorted(events):
            active += events[pos]
            maximum = max(maximum, active)
        return maximum, total_degree


def _prime(p):
    """Deterministic Miller-Rabin for the 64-bit prime fields used on the wire."""
    if type(p) is not int or not 2 <= p < 1 << 64:
        return False
    if p in (2, 3):
        return True
    if not p % 2:
        return False
    odd = p - 1
    shifts = 0
    while not odd % 2:
        odd //= 2
        shifts += 1
    for base in (2, 325, 9375, 28178, 450775, 9780504, 1795265022):
        if base % p == 0:
            continue
        x = pow(base, odd, p)
        if x in (1, p - 1):
            continue
        for _ in range(shifts - 1):
            x = x * x % p
            if x == p - 1:
                break
        else:
            return False
    return True


def _field_word(value, p):
    return type(value) is int and 0 <= value < p


def _solve(p, system, unknowns):
    """Return a unique solution of an augmented rectangular system, or None."""
    for col in range(unknowns):
        pivot = next((i for i in range(col, len(system)) if system[i][col]), None)
        if pivot is None:
            return None
        system[col], system[pivot] = system[pivot], system[col]
        inverse = pow(system[col][col], -1, p)
        row = [v * inverse % p for v in system[col]]
        system[col] = row
        for i, other in enumerate(system):
            if i != col and other[col]:
                multiple = other[col]
                system[i] = [(a - multiple * b) % p for a, b in zip(other, row)]
    if any(row[-1] for row in system[unknowns:]):
        return None
    return [row[-1] for row in system[:unknowns]]


@dataclass(frozen=True)
class Row:
    lo: int
    coeff: tuple

    @property
    def hi(self):
        return self.lo + len(self.coeff)

    def at(self, index):
        return self.coeff[index - self.lo] if self.lo <= index < self.hi else 0


class RankDefect(ValueError):
    """A candidate matrix fails to protect one of its advertised coordinate sets."""


class Codec:
    def __init__(self, plan, prime, coefficients):
        """Install explicit coefficient rows and verify all required local ranks."""
        if not _prime(prime):
            raise ValueError('the on-wire field must have a prime modulus below 2^64')
        self.plan = plan
        self.prime = prime
        self.word_bytes = ((prime - 1).bit_length() + 7) // 8
        it = iter(coefficients)
        self.rows = []
        for lo, hi in plan.order:
            for _ in range(plan.installed[lo, hi]):
                entries = next(it, None)
                if entries is None:
                    raise ValueError('missing coefficient row')
                x = tuple(entries)
                if len(x) != hi - lo or any(not _field_word(a, prime) for a in x):
                    raise ValueError('invalid coefficients for declared scope')
                self.rows.append(Row(lo, x))
        marker = object()
        if next(it, marker) is not marker:
            raise ValueError('extra coefficient row')
        self.rows = tuple(self.rows)
        self._verify_ranks()

    @classmethod
    def generate(cls, plan, prime=65537, seed=0, max_attempts=64):
        """Reproducibly sample the public matrix. Only fully verified draws are accepted."""
        if not _prime(prime) or type(max_attempts) is not int or max_attempts <= 0:
            raise ValueError('invalid field or trial count')
        rng = Random(seed)
        for trial in range(1, max_attempts + 1):
            rows = (tuple(rng.randrange(prime) for _ in range(hi - lo))
                    for lo, hi in plan.order for _ in range(plan.installed[lo, hi]))
            try:
                code = cls(plan, prime, rows)
            except RankDefect:
                continue
            code.trials = trial
            return code
        raise RankDefect('no verified matrix in the requested trials')

    def _indices(self, span):
        lo, hi = span
        return tuple(i for i, row in enumerate(self.rows) if lo <= row.lo and row.hi <= hi)

    def _verify_ranks(self):
        for span, radius in self.plan.radii.items():
            if not radius:
                continue
            rows = [self.rows[i] for i in self._indices(span)]
            for positions in combinations(range(*span), radius):
                system = [[row.at(pos) for pos in positions] + [0] for row in rows]
                if _solve(self.prime, system, radius) is None:
                    raise RankDefect(f'dependent local columns in {span} at {positions}')

    def encode(self, source):
        if len(source) != self.plan.size or any(not _field_word(x, self.prime) for x in source):
            raise ValueError('invalid original field vector')
        out = bytearray()
        for row in self.rows:
            value = sum(a * source[row.lo + j] for j, a in enumerate(row.coeff)) % self.prime
            out.extend(value.to_bytes(self.word_bytes, 'big'))
        return bytes(out)

    def local_packet(self, demand, broadcast):
        if demand not in self.plan.demands or len(broadcast) != self.plan.total * self.word_bytes:
            raise ValueError('unknown demand or invalid global broadcast length')
        w = self.word_bytes
        return b''.join(broadcast[w * i:w * (i + 1)] for i in self._indices(demand.interval))

    def decode(self, demand, cache, broadcast):
        return self.decode_local(demand, cache, self.local_packet(demand, broadcast))

    def decode_local(self, demand, cache, packet):
        """Decode using just this window's noisy copy and the rows supported inside it."""
        if demand not in self.plan.demands or len(cache) != demand.hi - demand.lo:
            raise ValueError('unknown demand or invalid cache length')
        holes = []
        known = []
        base = []
        for j, x in enumerate(cache):
            if x is None:
                holes.append(j)
                base.append(0)
            elif _field_word(x, self.prime):
                known.append(j)
                base.append(x)
            else:
                raise ValueError('invalid cached field element')
        if len(holes) > demand.erasures:
            raise ValueError('declared erasures exceed the receiver budget')
        local = [self.rows[i] for i in self._indices(demand.interval)]
        width = self.word_bytes
        if len(packet) != len(local) * width:
            raise ValueError('invalid local broadcast length')
        syndrome = []
        for i, row in enumerate(local):
            total = int.from_bytes(packet[i * width:(i + 1) * width], 'big')
            if total >= self.prime:
                raise ValueError('out-of-field parity symbol')
            start = row.lo - demand.lo
            cached = sum(a * base[start + j] for j, a in enumerate(row.coeff))
            syndrome.append((total - cached) % self.prime)

        def recover(indices):
            system = [[row.at(demand.lo + j) for j in indices] + [s] for row, s in zip(local, syndrome)]
            delta = _solve(self.prime, system, len(indices))
            if delta is None:
                return None
            answer = base.copy()
            for j, change in zip(indices, delta):
                answer[j] = (answer[j] + change) % self.prime
            return answer

        # The receiver may use a stronger rank guarantee supplied by a coincident demand.
        if self.plan.radii.get(demand.interval, 0) == len(cache):
            answer = recover(range(len(cache)))
            if answer is not None and sum(answer[j] != base[j] for j in known) <= demand.errors:
                return tuple(answer)
        else:
            for count in range(min(demand.errors, len(known)) + 1):
                for support in combinations(known, count):
                    answer = recover((*holes, *support))
                    if answer is not None:
                        return tuple(answer)
        raise ValueError('no recovery within the advertised erasure and error budgets')
