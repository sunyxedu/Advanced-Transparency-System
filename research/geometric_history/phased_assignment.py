"""Exact two-phase assignment algebra, without a commitment or proof backend.

The half encoders use dense interpolation for small diagnostics. Only selector
evaluation uses the logarithmic linearized-polynomial representation.
"""

from dataclasses import dataclass

from .counted_history import require
from .routing_index import extend, linearized_value


def trim(coefficients):
    values = list(coefficients)
    while values and values[-1] == 0:
        values.pop()
    return tuple(values)


def poly_value(field, coefficients, x):
    result = 0
    for coefficient in reversed(coefficients):
        result = field.mul(result, x) ^ coefficient
    return result


def poly_add(left, right):
    result = [0] * max(len(left), len(right))
    for values in (left, right):
        for i, value in enumerate(values):
            result[i] ^= value
    return trim(result)


def poly_mul(field, left, right):
    if not left or not right:
        return ()
    result = [0] * (len(left) + len(right) - 1)
    for i, a in enumerate(left):
        for j, b in enumerate(right):
            result[i + j] ^= field.mul(a, b)
    return trim(result)


def interpolate(field, points, values):
    """Incremental Newton interpolation, including the empty polynomial."""
    require(len(points) == len(values) and len(set(points)) == len(points),
            'interpolation points')
    result, basis = (), (1,)
    for x, y in zip(points, values):
        numerator = y ^ poly_value(field, result, x)
        scale = field.mul(numerator, field.inv(poly_value(field, basis, x)))
        result = poly_add(result, tuple(field.mul(scale, a) for a in basis))
        basis = poly_mul(field, basis, (x, 1))
    return result


def _element(field, x):
    return type(x) is int and 0 <= x < field.size


def _public_profile(field, half, shift, public):
    require(type(half) is int and half >= 1 and half & (half - 1) == 0
            and 2 * half <= field.size, 'half size')
    require(type(shift) is int and shift in (0, half), 'half shift')
    require(type(public) is tuple and all(type(p) is tuple and len(p) == 2
            and type(p[0]) is int and 0 <= p[0] < half and _element(field, p[1])
            for p in public), 'public inputs')
    positions = [p[0] for p in public]
    require(positions == sorted(set(positions)), 'canonical public positions')
    points = tuple(shift ^ p[0] for p in public)
    interpolant = interpolate(field, points, tuple(p[1] for p in public))
    vanishing = (1,)
    for point in points:
        vanishing = poly_mul(field, vanishing, (point, 1))
    return interpolant, vanishing


@dataclass(frozen=True)
class HalfOracle:
    half: int
    shift: int
    public: tuple
    witness: tuple

    def polynomials(self, field):
        public, vanishing = _public_profile(field, self.half, self.shift, self.public)
        require(type(self.witness) is tuple and all(_element(field, a) for a in self.witness)
                and len(self.witness) <= self.half - len(self.public),
                'half witness degree or field')
        return public, vanishing

    def coefficients(self, field):
        public, vanishing = self.polynomials(field)
        return poly_add(public, poly_mul(field, vanishing, self.witness))


def encode_half(field, half, shift, public, values):
    public_polynomial, vanishing = _public_profile(field, half, shift, public)
    require(type(values) is tuple and len(values) == half
            and all(_element(field, x) for x in values), 'half assignment')
    require(all(values[i] == x for i, x in public), 'public input mismatch')
    public_positions = {i for i, _ in public}
    points, quotients = [], []
    for i, value in enumerate(values):
        if i in public_positions:
            continue
        x = i ^ shift
        difference = value ^ poly_value(field, public_polynomial, x)
        points.append(x)
        quotients.append(field.mul(difference, field.inv(poly_value(field, vanishing, x))))
    return HalfOracle(half, shift, public, interpolate(field, points, quotients))


class SplitAssignment:
    def __init__(self, field, early, late):
        require(isinstance(early, HalfOracle) and isinstance(late, HalfOracle)
                and early.half == late.half and early.shift == 0
                and late.shift == early.half, 'phase domains')
        self.field, self.half, self.early, self.late = field, early.half, early, late
        self.early_polynomial = early.coefficients(field)
        self.late_polynomial = late.coefficients(field)
        coefficients = (1,)
        for i in range(self.half.bit_length() - 1):
            coefficients, _ = extend(field, coefficients, 1 << i)
        self.selector_linearized = coefficients
        self.selector_scale = field.inv(linearized_value(field, coefficients, self.half))

    def selector(self, x):
        require(_element(self.field, x), 'evaluation point')
        return self.field.mul(self.selector_scale,
                              linearized_value(self.field, self.selector_linearized, x))

    def evaluate(self, x):
        right = self.selector(x)
        return (self.field.mul(right ^ 1, poly_value(self.field, self.early_polynomial, x))
                ^ self.field.mul(right, poly_value(self.field, self.late_polynomial, x)))

    def coefficients(self):
        selector = [0] * (self.half + 1)
        for i, a in enumerate(self.selector_linearized):
            selector[1 << i] = self.field.mul(a, self.selector_scale)
        left = poly_add(selector, (1,))
        return poly_add(poly_mul(self.field, left, self.early_polynomial),
                        poly_mul(self.field, selector, self.late_polynomial))
