"""Small exact binary-field arithmetic for relation diagnostics, not crypto."""

from .counted_history import require


def remainder(value, modulus):
    while value.bit_length() >= modulus.bit_length():
        value ^= modulus << (value.bit_length() - modulus.bit_length())
    return value


def polynomial_gcd(a, b):
    while b:
        a, b = b, remainder(a, b)
    return a


class BinaryField:
    def __init__(self, modulus=0x1100B):
        require(type(modulus) is int and modulus > 2, 'field modulus')
        self.modulus = modulus
        self.bits = modulus.bit_length() - 1
        self.size = 1 << self.bits
        # Rabin's irreducibility criterion, including every prime divisor.
        factors, remaining, prime = set(), self.bits, 2
        while prime * prime <= remaining:
            while remaining % prime == 0:
                factors.add(prime)
                remaining //= prime
            prime += 1
        if remaining > 1:
            factors.add(remaining)
        x = remainder(2, modulus)
        value = x
        for i in range(1, self.bits + 1):
            value = self.mul(value, value)
            if any(i == self.bits // p for p in factors):
                require(polynomial_gcd(value ^ x, modulus) == 1, 'reducible modulus')
        require(value == x, 'reducible modulus')

    def mul(self, a, b):
        out = 0
        while b:
            if b & 1:
                out ^= a
            b >>= 1
            a <<= 1
            if a & self.size:
                a ^= self.modulus
        return out

    def inv(self, a):
        require(type(a) is int and 0 < a < self.size, 'field inverse')
        result, exponent = 1, self.size - 2
        while exponent:
            if exponent & 1:
                result = self.mul(result, a)
            a = self.mul(a, a)
            exponent >>= 1
        return result

    def inverses(self, values):
        if not values:
            return []
        prefix, product = [], 1
        for x in values:
            require(type(x) is int and 0 < x < self.size, 'batch inverse')
            prefix.append(product)
            product = self.mul(product, x)
        reciprocal = self.inv(product)
        out = [0] * len(values)
        for i in range(len(values) - 1, -1, -1):
            out[i] = self.mul(reciprocal, prefix[i])
            reciprocal = self.mul(reciprocal, values[i])
        return out
