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

    empty_commitment = 1
    empty_witness = 1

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
        self.outside = {}
        self._pairs = {}
        n = 1
        while n <= size:
            basis = [None] * n
            nodes = [None] * (2*n)

            def complements(lo, hi, u, at):
                nodes[at] = u
                if hi == lo + 1:
                    basis[lo] = u
                    return
                mid = (lo + hi) // 2
                left, right = u, u
                for i in range(lo, mid):
                    right = pow(right, self.primes[i], modulus)
                for i in range(mid, hi):
                    left = pow(left, self.primes[i], modulus)
                complements(lo, mid, left, 2*at)
                complements(mid, hi, right, 2*at+1)

            complements(0, n, base, 1)
            self.bases[n] = tuple(basis)
            self.outside[n] = tuple(nodes)
            n *= 2

    def wire(self, x):
        return self.normalize(x).to_bytes(self.width, "big")

    def normalize(self, x):
        return x % self.modulus

    def witness_wire(self, witness):
        return self.wire(witness)

    @staticmethod
    def difference(old, new):
        return int.from_bytes(new,"big") - int.from_bytes(old,"big")

    def point(self, size, index, value):
        return pow(self.bases[size][index],int.from_bytes(value,"big"),self.modulus)

    def combine(self, left, right):
        return self.normalize(left*right)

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
        require(c == self.normalize(expected), "different static cell")

    def change(self, size, commitment, differences):
        for j, delta in differences:
            commitment = commitment * pow(self.bases[size][j], delta, self.modulus) % self.modulus
        return commitment

    def update_opening(self, size, index, opening, differences):
        for j, delta in differences:
            if j == index or delta == 0:
                continue
            lo, hi = sorted((index, j))
            key = size, lo, hi
            if key not in self._pairs:
                first, second = self.primes[lo], self.primes[hi]
                x = pow(first, -1, second)
                y = (1-x*first) // second
                bases = self.bases[size]
                self._pairs[key] = pow(bases[hi], x, self.modulus) * pow(bases[lo], y, self.modulus) % self.modulus
            opening = opening * pow(self._pairs[key], delta, self.modulus) % self.modulus
        return opening


class RunOpenings:
    """Calculate one globally indexed sparse run's witnesses in q log2(q) resumable steps."""

    def __init__(self, backend, size, start, width, get_value):
        require(size in backend.bases and width > 0 and width.bit_count() == 1 and start % width == 0 and
                0 <= start < start+width <= size, "invalid sealed interval")
        self.backend, self.start, self.width = backend, start, width
        self.height = width.bit_length()-1
        self.get_value = get_value
        self.used, self.limit = 0, width*self.height
        self.pair = None
        outside = backend.outside[size][(size+start)//width]
        # Integer heap addresses model already reserved, initially unwritten RAM.
        # Exactly 2q-1 pairs can be stored, including when publication stops mid-job.
        self.heap = {1: (outside, 1)}

    @property
    def done(self):
        return self.used == self.limit

    def step(self):
        require(not self.done, "sealed run already finished")
        depth, offset = divmod(self.used, self.width)
        half = self.width >> (depth+1)
        child, k = divmod(offset, half)
        dest = (2 << depth) + child
        u, v = self.heap[dest//2] if k == 0 else self.pair
        coordinate = self.start + (child ^ 1)*half + k
        e = self.backend.primes[coordinate]
        message = int.from_bytes(self.get_value(coordinate), "big")
        modulus = self.backend.modulus
        self.pair = pow(u, e, modulus), pow(v, e, modulus)*pow(u, message, modulus) % modulus
        if k + 1 == half:
            self.heap[dest] = self.pair
        self.used += 1

    def opening(self, coordinate):
        require(self.done and self.start <= coordinate < self.start + self.width, "run opening not ready")
        return self.backend.wire(self.heap[self.width+coordinate-self.start][1])
