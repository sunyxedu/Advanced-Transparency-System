"""Public auxiliary-NTT Boolean circuits; not a secure signature implementation.

Compilation uses scalar public parameters and fixed wire indices. Evaluation
uses bounded lane words only. This implements the elementary O(r log^3 r)
circuit, NOT the asymptotically faster published Harvey--van der Hoeven one.
"""

from dataclasses import dataclass
from math import isqrt

from .word_verifier import Planes


@dataclass(frozen=True)
class Circuit:
    input_bits: int
    auxiliary_prime: int
    transform_length: int
    gates: tuple
    outputs: tuple

    @property
    def wire_count(self):
        return 2 + 2 * self.input_bits + len(self.gates)

    def evaluate(self, words, left, right, active):
        """One lane word per wire; input/output tuples contain bit planes."""
        if len(left) != self.input_bits or len(right) != self.input_bits:
            raise ValueError("wrong multiplication input width")
        if not 0 <= active <= words.full:
            raise ValueError("invalid circuit active mask")
        values = [0, active]
        for value in left + right:
            if not 0 <= value <= words.full or value & ~active:
                raise ValueError("noncanonical multiplication lane")
            values.append(value)
        for kind, a, b in self.gates:
            words.loads += 2
            values.append(words.op(kind, values[a], values[b]))
        words.loads += len(self.outputs)
        return tuple(values[i] for i in self.outputs)


class Builder:
    """Gate construction and constant folding are PUBLIC SETUP work."""
    width = full = 1

    def __init__(self, input_bits):
        self.input_bits = input_bits
        self.base = 2 + 2 * input_bits
        self.gates, self.memo = [], {}
        self.loads = 0

    def mask(self, bits):
        if bits not in (0, 1):
            raise ValueError("invalid symbolic mask")
        return bits

    def op(self, kind, a, b=0):
        if kind not in ('and', 'or', 'xor'):
            raise ValueError("unexpected symbolic operation")
        if a > b:
            a, b = b, a
        if a == b:
            return 0 if kind == 'xor' else a
        if a == 0:
            return 0 if kind == 'and' else b
        if a == 1:
            if kind == 'and':
                return b
            if kind == 'or':
                return 1
        key = kind, a, b
        if key not in self.memo:
            self.memo[key] = self.base + len(self.gates)
            self.gates.append(key)
        return self.memo[key]


def is_prime(value):
    """Exact trial division for PUBLIC diagnostic setup; cost is not hidden."""
    if value < 2:
        return False
    return all(value % divisor for divisor in range(2, isqrt(value) + 1))


def compile_multiplier(bits):
    if bits < 1:
        raise ValueError("invalid multiplication width")
    length = 1 << (2 * bits - 1).bit_length()
    prime = length + 1
    while prime < length ** 73 and not is_prime(prime):
        prime += length
    if prime >= length ** 73:
        raise ValueError("unsupported bounded auxiliary-prime setup")
    root = next((x for x in range(2, prime)
                 if pow(x, length, prime) == 1 and pow(x, length // 2, prime) == prime - 1), None)
    if root is None:
        raise ValueError("auxiliary root missing")
    builder = Builder(bits)
    field = Planes(1, prime, builder)
    zero = field.constant(0, field.bits)
    left = [((2 + i,),) + (field.zero,) * (field.bits - 1) for i in range(bits)]
    right = [((2 + bits + i,),) + (field.zero,) * (field.bits - 1) for i in range(bits)]
    left += [zero] * (length - bits)
    right += [zero] * (length - bits)

    def transform(data, inverse=False):
        width = length.bit_length() - 1
        # Public wire permutation at compile time, never a received-lane gather.
        order = [int(f'{i:0{width}b}'[::-1], 2) for i in range(length)]
        values = [data[i] for i in order]
        span = 2
        while span <= length:
            for start in range(0, length, span):
                for j in range(span // 2):
                    exponent = j * length // span * (-1 if inverse else 1)
                    twiddle = field.constant(pow(root, exponent, prime), field.bits)
                    a = values[start + j]
                    b = field.mod_multiply(values[start + j + span // 2], twiddle)
                    values[start + j] = field.mod_add(a, b)
                    values[start + j + span // 2] = field.mod_subtract(a, b)
            span *= 2
        if inverse:
            scale = field.constant(pow(length, -1, prime), field.bits)
            values = [field.mod_multiply(value, scale) for value in values]
        return values

    a, b = transform(left), transform(right)
    coefficients = transform([field.mod_multiply(x, y) for x, y in zip(a, b)], True)
    carry, outputs = zero, []
    for coefficient in coefficients[:2 * bits]:
        total = field.add(coefficient, carry, field.bits + 1)
        outputs.append(total[0][0])
        carry = total[1:]
    return Circuit(bits, prime, length, tuple(builder.gates), tuple(outputs))


@dataclass(frozen=True)
class ModularCircuits:
    modulus: int
    bits: int
    reciprocal: int
    narrow: Circuit
    wide: Circuit

    @property
    def address_slots(self):
        # Conservative simultaneous interpreter/wiring/output storage allowance.
        return 16 * (self.narrow.wire_count + self.wide.wire_count)


def setup_modular(modulus):
    if modulus < 3:
        raise ValueError("invalid modular circuit parameter")
    bits = (modulus - 1).bit_length()
    return ModularCircuits(modulus, bits, (1 << (2 * bits)) // modulus,
                           compile_multiplier(bits), compile_multiplier(2 * bits))


class CircuitPlanes(Planes):
    def __init__(self, count, modulus, words, circuits, physical_word_width):
        if circuits.modulus != modulus or circuits.bits != (modulus - 1).bit_length():
            raise ValueError("incompatible trusted circuits")
        if physical_word_width < words.width or physical_word_width < 8 or physical_word_width & (physical_word_width - 1):
            raise ValueError("invalid physical address width")
        required_slots = circuits.address_slots + 64 * count * (circuits.bits + 1) ** 2
        if required_slots.bit_length() > physical_word_width:
            raise ValueError("physical word cannot address circuit workspace")
        super().__init__(count, modulus, words)
        self.circuits = circuits

    def integer_multiply(self, a, b, circuit):
        width = circuit.input_bits
        if len(a) > width or len(b) > width:
            raise ValueError("circuit product width exceeded")
        a = a + (self.zero,) * (width - len(a))
        b = b + (self.zero,) * (width - len(b))
        output = [[] for _ in range(2 * width)]
        for chunk, active in enumerate(self.active):
            left = tuple(plane[chunk] for plane in a)
            right = tuple(plane[chunk] for plane in b)
            values = circuit.evaluate(self.words, left, right, active)
            for row, value in zip(output, values):
                row.append(value)
        return tuple(tuple(row) for row in output)

    def mod_multiply(self, a, b):
        circuits = self.circuits
        value = self.integer_multiply(a, b, circuits.narrow)
        mu = self.constant(circuits.reciprocal, self.bits + 1)
        scaled = self.integer_multiply(value, mu, circuits.wide)
        quotient = scaled[2 * self.bits:3 * self.bits]
        removed = self.integer_multiply(quotient, self.constant(self.q, self.bits), circuits.narrow)
        remainder, _ = self.subtract(value, removed, 2 * self.bits)
        difference, borrow = self.subtract(remainder, self.constant(self.q, 2 * self.bits))
        return self.select(borrow, remainder, difference)[:self.bits]
