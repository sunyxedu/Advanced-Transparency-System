"""Public RSA vector operations for sealed, fixed-length rows (Catalano–Fiore)."""

from dataclasses import dataclass
from math import gcd
from struct import pack

from Crypto.Util.number import isPrime

from external_prefix_caps import hashed
from packed_digit_runs import require


def natural(value):
    return value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")


@dataclass(frozen=True, slots=True)
class Prepared:
    commitment: bytes
    openings: tuple


class StaticVector:
    """The caller pins a correctly generated public modulus, base and index primes."""

    def __init__(self, modulus, base, primes):
        self.modulus, self.base, self.primes = modulus, base, tuple(primes)
        self.width = (modulus.bit_length() + 7) // 8
        size = len(self.primes)
        require(modulus > 3 and modulus % 2 and 1 < base < modulus and gcd(modulus, base) == 1 and
                size.bit_count() == 1 and len(set(self.primes)) == size and
                all(type(e) is int and e.bit_length() == 257 and isPrime(e, false_positive_prob=2**-128)
                    for e in self.primes), "invalid public vector parameters")
        self.identity = hashed(b"row-rsa-cf-v1", natural(modulus), natural(base), pack(">Q", size),
                               *(natural(e) for e in self.primes))
        self.bases = {}
        n = 1
        while n <= size:
            basis = [None] * n

            def complements(lo, hi, u):
                if hi == lo + 1:
                    basis[lo] = u
                    return
                mid = (lo + hi) // 2
                left, right = u, u
                for i in range(lo, mid):
                    right = pow(right, self.primes[i], modulus)
                for i in range(mid, hi):
                    left = pow(left, self.primes[i], modulus)
                complements(lo, mid, left)
                complements(mid, hi, right)

            complements(0, n, base)
            self.bases[n] = tuple(basis)
            n *= 2

    def wire(self, x):
        return x.to_bytes(self.width, "big")

    def unit(self, body):
        require(type(body) is bytes and len(body) == self.width, "incorrect group encoding")
        x = int.from_bytes(body, "big")
        require(0 < x < self.modulus and gcd(x, self.modulus) == 1, "expected a group unit")
        return x

    def messages(self, rows):
        require(len(rows) in self.bases and all(type(v) is bytes and len(v) == 32 for v in rows),
                "invalid static row vector")
        return tuple(int.from_bytes(v, "big") for v in rows)

    def commit(self, rows):
        messages = self.messages(rows)
        c = 1
        for base, value in zip(self.bases[len(rows)], messages, strict=True):
            c = c * pow(base, value, self.modulus) % self.modulus
        return self.wire(c)

    def prepare(self, rows):
        messages = self.messages(rows)
        n = len(messages)
        openings = [None] * n

        def extend(pair, lo, hi):
            u, v = pair
            for i in range(lo, hi):
                e = self.primes[i]
                v = pow(v, e, self.modulus) * pow(u, messages[i], self.modulus) % self.modulus
                u = pow(u, e, self.modulus)
            return u, v

        def walk(lo, hi, pair):
            if hi == lo + 1:
                openings[lo] = self.wire(pair[1])
                return
            mid = (lo + hi) // 2
            walk(lo, mid, extend(pair, mid, hi))
            walk(mid, hi, extend(pair, lo, mid))

        walk(0, n, (self.base, 1))
        return Prepared(self.commit(rows), tuple(openings))

    def check(self, size, index, value, commitment, opening):
        require(size in self.bases and type(index) is int and 0 <= index < size and
                type(value) is bytes and len(value) == 32, "invalid static opening index or value")
        c, w = self.unit(commitment), self.unit(opening)
        message = int.from_bytes(value, "big")
        expected = pow(self.bases[size][index], message, self.modulus) * pow(w, self.primes[index], self.modulus)
        require(c == expected % self.modulus, "different static cell")
