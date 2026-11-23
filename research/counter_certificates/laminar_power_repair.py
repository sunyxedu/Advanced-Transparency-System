"""One public field element defines every coefficient of a laminar broadcast matrix."""

from dataclasses import dataclass
from fractions import Fraction
from math import comb, isqrt

from laminar_window_repair import Codec, Plan, _field_word, _prime


@dataclass(frozen=True)
class Support:
    lo: int
    hi: int
    weight: int


class Powers:
    def __init__(self, size, demands):
        # Regenerate the matching-feasible template directly from the agreed receiver contract.
        self.plan = Plan(size, demands)
        self.rows = []
        first = dict.fromkeys(self.plan.roots, 0)
        required = dict(self.plan.radii)
        self.requirements = {}
        for span in self.plan.order:
            lo, hi = span
            end = first[span] + self.plan.installed[span]
            self.rows.extend(Support(lo, hi, w) for w in range(first[span], end))
            children = self.plan.children[span]
            for child in children:
                first[child] = end
            radius = required[span]
            if not radius:
                continue
            if self.plan.installed[span]:
                self.requirements[span] = radius
            else:
                # Every check lies in a single child. Demands for this window factor
                # into the corresponding per-child ranks, including the clipped radius.
                if hi - lo != sum(b - a for a, b in children):
                    raise ValueError('no check covers an exposed positive-radius coordinate')
                for child in children:
                    required[child] = max(required[child], min(radius, child[1] - child[0]))
        self.rows = tuple(self.rows)

    def local(self, span):
        return tuple(row for row in self.rows if span[0] <= row.lo and row.hi <= span[1])

    def degree_bounds(self):
        """Maximum normalized minor degree and summed bound on exceptional nonzero bases."""
        maximum = total = 0
        for span, d in self.requirements.items():
            weights = sorted(r.weight for r in self.local(span))
            width = span[1] - span[0]
            # Across all permutations of k selected rows/columns, the worst difference
            # pairs high and low weights with the furthest remaining column positions.
            bound = _spread(width, d, weights)
            maximum = max(maximum, bound)
            total += comb(width, d) * bound
        return maximum, total

    def failure_bound(self, field_size):
        """Union bound when t is drawn uniformly from the nonzero field elements."""
        if field_size < 2:
            raise ValueError('invalid field size')
        return min(Fraction(1), Fraction(self.degree_bounds()[1], field_size - 1))

    def integer_bound(self, cap):
        """Upper bound on normalized absolute determinants at 2, saturated at cap."""
        if type(cap) is not int or cap < 1:
            raise ValueError('invalid determinant cap')
        maximum = 1
        for span, d in self.requirements.items():
            weights = sorted(r.weight for r in self.local(span))
            width = span[1] - span[0]
            distinct = sorted(set(weights))
            cases = []
            if len(distinct) >= d:
                cases.append((_spread(width, d, distinct), 1))
            if len(distinct) < len(weights) and d >= 2:
                # Equal-weight rows have disjoint supports. Fixing the unordered
                # columns assigned to that weight permits at most one ordering.
                cases.append((_spread(width, d, weights), 2))
            for spread, divisor in cases:
                if spread == 0:
                    continue
                if spread >= cap.bit_length():
                    return cap
                terms = 1
                for factor in range(2, d + 1):
                    terms *= factor
                    if terms >= cap * divisor:
                        return cap
                # The maximum-weight permutation, like the minimum, is unique.
                bound = (1 + terms // divisor) << (spread - 1)
                maximum = max(maximum, bound)
                if maximum >= cap:
                    return cap
        return maximum


def _spread(width, count, weights):
    return sum((weights[-i - 1] - weights[i]) * (width - 1 - 2*i) for i in range(count//2))


def _distinct_powers(field, point, width):
    """Test multiplicative order >= width in O(sqrt(width)) field operations."""
    if width <= 1:
        return True
    if width > field.size - 1:
        return False
    step = isqrt(width - 1) + 1
    baby = {}
    value = 1
    for i in range(step):
        if value in baby:
            return False
        baby[value] = i
        value = field.mul(value, point)
    stride = value
    for j in range(1, (width - 2) // step + 2):
        if value in baby and j * step - baby[value] < width:
            return False
        value = field.mul(value, stride)
    return True


def greedy_minor(rows, positions):
    """Return the unique minimum-weight feasible assignment, or None."""
    if len(rows) != len(positions) or len(set(positions)) != len(positions):
        raise ValueError('expected a square minor with distinct columns')
    available = sorted(positions)
    answer = [None] * len(rows)
    for i in sorted(range(len(rows)), key=lambda j: -rows[j].weight):
        row = rows[i]
        chosen = next((j for j, x in enumerate(available) if row.lo <= x < row.hi), None)
        if chosen is None:
            return None
        answer[i] = available.pop(chosen)
    return tuple(answer)


class _Residues:
    def __init__(self, prime):
        if not _prime(prime):
            raise ValueError('invalid prime modulus')
        self.size = prime

    def add(self, a, b):
        return (a + b) % self.size

    def mul(self, a, b):
        return a * b % self.size

    def power(self, a, exponent):
        return pow(a, exponent, self.size)


class _GeometricRow:
    def __init__(self, spec, field, point):
        self.lo, self.hi = spec.lo, spec.hi
        self.field = field
        self.ratio = field.power(point, spec.weight)

    def at(self, position):
        if not self.lo <= position < self.hi:
            return 0
        return self.field.power(self.ratio, position - self.lo)

    @property
    def coeff(self):
        a = 1
        for _ in range(self.hi - self.lo):
            yield a
            a = self.field.mul(a, self.ratio)


class _Wire:
    _indices = Codec._indices
    local_packet = Codec.local_packet
    decode = Codec.decode

    def _configure(self, layout, field, point):
        if not _field_word(point, field.size) or not point:
            raise ValueError('a nonzero field parameter is required')
        self.layout = layout
        self.plan = layout.plan
        self.field = field
        self.point = point
        self.word_bytes = ((field.size - 1).bit_length() + 7) // 8
        self.rows = tuple(_GeometricRow(r, field, point) for r in layout.rows)

    def encode(self, source):
        """Read each source symbol once; disjoint rows of equal priority never overlap."""
        begins, ends = {}, {}
        for i, row in enumerate(self.rows):
            begins.setdefault(row.lo, []).append(i)
            ends.setdefault(row.hi, []).append(i)
        accum = [0] * len(self.rows)
        next_coefficient = {}
        count = 0
        for value in source:
            if count >= self.plan.size or not _field_word(value, self.field.size):
                raise ValueError('extra or noncanonical source element')
            for i in ends.get(count, ()):
                del next_coefficient[i]
            for i in begins.get(count, ()):
                next_coefficient[i] = 1
            for i, phase in next_coefficient.items():
                accum[i] = self.field.add(accum[i], self.field.mul(value, phase))
                next_coefficient[i] = self.field.mul(phase, self.rows[i].ratio)
            count += 1
        if count != self.plan.size:
            raise ValueError('incomplete source')
        return b''.join(v.to_bytes(self.word_bytes, 'big') for v in accum)


class PrimePowers(_Wire):
    decode_local = Codec.decode_local

    def __init__(self, layout, prime, point=2, *, certificate='ranks'):
        self.prime = prime
        self._configure(layout, _Residues(prime), point)
        if certificate == 'integer':
            if point != 2 or layout.integer_bound(prime) >= prime:
                raise ValueError('integer determinant bound does not certify this modulus and base')
        elif certificate == 'vandermonde':
            width = 0
            for span, radius in layout.requirements.items():
                if self.plan.installed[span] < radius:
                    raise ValueError('local consecutive rows alone do not cover this demand')
                if radius > 1:
                    width = max(width, span[1] - span[0])
            if not _distinct_powers(self.field, point, width):
                raise ValueError('evaluation points repeat inside a protected window')
        elif certificate == 'ranks':
            Codec._verify_ranks(self)
        else:
            raise ValueError('unknown exact certificate')
        self.failure_probability = Fraction(0)
        self.certificate = certificate

    @classmethod
    def sample(cls, layout, prime):
        """One uniform nonzero draw, with explicit failure bound and no enumeration of minors."""
        from secrets import randbelow

        field = _Residues(prime)
        bound = layout.failure_bound(prime)
        if bound >= 1:
            raise ValueError('no informative sampling bound for this field and demand family')
        result = cls.__new__(cls)
        result.prime = prime
        result._configure(layout, field, randbelow(prime - 1) + 1)
        result.failure_probability = bound
        result.certificate = 'sampled'
        return result


def _binary_field(modulus):
    from pathlib import Path
    import sys
    repository_research = str(Path(__file__).resolve().parents[1])
    if repository_research not in sys.path:
        sys.path.insert(0, repository_research)
    from geometric_history.binary_field import BinaryField, remainder

    class Arithmetic(BinaryField):
        @staticmethod
        def add(a, b):
            return a ^ b

        def power(self, a, exponent):
            result = 1
            while exponent:
                if exponent & 1:
                    result = self.mul(result, a)
                a = self.mul(a, a)
                exponent >>= 1
            return result

        def inverse(self, a):
            # Polynomial extended Euclid keeps inversions inexpensive for a long extension.
            if not _field_word(a, self.size) or not a:
                raise ValueError('expected a nonzero field element')
            u, v = a, self.modulus
            x, y = 1, 0
            while u != 1:
                shift = u.bit_length() - v.bit_length()
                if shift < 0:
                    u, v = v, u
                    x, y = y, x
                    shift = -shift
                u ^= v << shift
                x ^= y << shift
            return remainder(x, self.modulus)

    return Arithmetic(modulus)


def _binary_solve(field, system, n):
    for j in range(n):
        pivot = next((i for i in range(j, len(system)) if system[i][j]), None)
        if pivot is None:
            return None
        system[j], system[pivot] = system[pivot], system[j]
        factor = field.inverse(system[j][j])
        row = [field.mul(v, factor) for v in system[j]]
        system[j] = row
        for i, other in enumerate(system):
            if i != j and other[j]:
                x = other[j]
                system[i] = [a ^ field.mul(b, x) for a, b in zip(other, row)]
    if any(row[-1] for row in system[n:]):
        return None
    return [row[-1] for row in system[:n]]


class BinaryPowers(_Wire):
    def __init__(self, layout, modulus):
        field = _binary_field(modulus)
        if field.bits <= layout.degree_bounds()[0]:
            raise ValueError('extension degree does not exceed the normalized minor degree')
        # x mod an irreducible polynomial of degree m has minimal polynomial of degree m.
        point = 1 if field.bits == 1 else 2
        self._configure(layout, field, point)
        self.failure_probability = Fraction(0)
        self.certificate = 'extension'

    def decode_local(self, demand, cache, packet):
        from itertools import combinations

        if demand not in self.plan.demands or len(cache) != demand.hi - demand.lo:
            raise ValueError('unknown demand or invalid cache width')
        local = [self.rows[j] for j in self._indices(demand.interval)]
        if len(packet) != len(local) * self.word_bytes:
            raise ValueError('invalid local parity length')
        erasures, retained = [], []
        values = []
        for j, v in enumerate(cache):
            if v is None:
                erasures.append(j)
                values.append(0)
            elif _field_word(v, self.field.size):
                retained.append(j)
                values.append(v)
            else:
                raise ValueError('invalid cached element')
        if len(erasures) > demand.erasures:
            raise ValueError('too many erasures')
        syndrome = []
        for i, row in enumerate(local):
            start = i * self.word_bytes
            value = int.from_bytes(packet[start:start+self.word_bytes], 'big')
            if value >= self.field.size:
                raise ValueError('out-of-field parity')
            for j, a in enumerate(row.coeff):
                value ^= self.field.mul(a, values[row.lo - demand.lo + j])
            syndrome.append(value)
        full = self.plan.radii.get(demand.interval, 0) == len(cache)
        if full:
            supports = [retained]
        else:
            supports = (changed for k in range(min(len(retained), demand.errors) + 1)
                        for changed in combinations(retained, k))
        for changed in supports:
            missing = (*erasures, *changed)
            system = [[row.at(demand.lo + j) for j in missing] + [s] for row, s in zip(local, syndrome)]
            delta = _binary_solve(self.field, system, len(missing))
            if delta is not None:
                if full and sum(x != 0 for x in delta[len(erasures):]) > demand.errors:
                    break
                result = values.copy()
                for j, x in zip(missing, delta):
                    result[j] ^= x
                return tuple(result)
        raise ValueError('no recovery within the supplied budgets')
