"""Exact coded-quorum diagnostic. Public fixture keys are NOT secure keys.

Checks a common-input, one-time component; not a log or production signature.
"""
from __future__ import annotations

import argparse
from fractions import Fraction
from hashlib import sha256
from itertools import combinations, product
import json
from math import comb
from pathlib import Path


def mul(x: int, y: int) -> int:
    out = 0
    while y:
        if y & 1:
            out ^= x
        x <<= 1
        if x & 256:
            x ^= 0x11B
        y >>= 1
    return out


def power(x: int, n: int) -> int:
    out = 1
    while n:
        if n & 1:
            out = mul(out, x)
        x = mul(x, x)
        n >>= 1
    return out


def evaluate(coeffs: bytes | list[int], x: int) -> int:
    out = 0
    for coefficient in reversed(coeffs):
        out = mul(out, x) ^ coefficient
    return out


def vanishing(points: list[int]) -> list[int]:
    out = [1]
    for x in points:
        new = [0] * (len(out) + 1)
        for j, value in enumerate(out):
            new[j] ^= mul(value, x)
            new[j + 1] ^= value
        out = new
    return out


def interpolate(points: list[int], values: list[int]) -> bytes:
    assert len(points) == len(values) and len(set(points)) == len(points)
    out = [0] * len(points)
    for i, x in enumerate(points):
        basis = vanishing(points[:i] + points[i + 1:])
        scale = mul(values[i], power(evaluate(basis, x), 254))
        for j, value in enumerate(basis):
            out[j] ^= mul(scale, value)
    return bytes(out)


def layout(n: int, m: int, d: int | None = None) -> list[list[int]]:
    if n < 4 or (n - 1) % 3 or m < 1:
        raise ValueError('unsupported profile')
    h = (n - 1) // 3 + 1
    if d is None:
        d = (m + h - 1) // h
    if d < 1 or n * d > 256:
        raise ValueError('not enough distinct field points')
    return [list(range(i * d, (i + 1) * d)) for i in range(n)]


def selected(message: bytes, points: list[int]) -> bytes:
    return bytes(evaluate(message, x) for x in points)


def digits(word: bytes, digit_bits: int = 4) -> tuple[int, ...]:
    if digit_bits not in (4, 8):
        raise ValueError('unsupported digit width')
    base = 1 << digit_bits
    data = []
    for x in word:
        data.extend((x >> 4, x & 15) if digit_bits == 4 else (x,))
    maximum = len(data) * (base - 1)
    checksum = sum(base - 1 - x for x in data)
    count = 1
    while maximum >= base ** count:
        count += 1
    return tuple(data + [(checksum // base ** j) % base for j in reversed(range(count))])


def step(context: bytes, role: int, chain: int, index: int, value: bytes) -> bytes:
    prefix = b'coded-quorum-diagnostic/chain/v1' + len(context).to_bytes(4, 'big')
    address = role.to_bytes(4, 'big') + chain.to_bytes(4, 'big') + index.to_bytes(4, 'big')
    return sha256(prefix + context + address + value).digest()


def walk(context: bytes, role: int, chain: int, value: bytes, start: int, end: int) -> bytes:
    for index in range(start, end):
        value = step(context, role, chain, index, value)
    return value


class FixtureKey:
    def __init__(self, context: bytes, role: int, word_bytes: int):
        self.context, self.role, self.word_bytes = context, role, word_bytes
        count = len(digits(bytes(word_bytes)))
        # Deliberately public deterministic fixture material; no security claim.
        self.starts = tuple(sha256(b'PUBLIC TEST KEY' + context + role.to_bytes(4, 'big')
                                  + j.to_bytes(4, 'big')).digest() for j in range(count))
        self.public = tuple(walk(context, role, j, value, 0, 15)
                            for j, value in enumerate(self.starts))
        self.used = False

    def sign(self, word: bytes) -> tuple[bytes, ...]:
        if self.used:
            raise ValueError('one-time key already used')
        self.used = True
        return self.corrupt_sign(word)

    def corrupt_sign(self, word: bytes) -> tuple[bytes, ...]:
        """Model a corrupted role, whose secret key the adversary controls."""
        if len(word) != self.word_bytes:
            raise ValueError('word length')
        return tuple(walk(self.context, self.role, j, value, 0, digit)
                     for j, (value, digit) in enumerate(zip(self.starts, digits(word))))


def verify_word(context: bytes, role: int, public: tuple[bytes, ...],
                word: bytes, signature: tuple[bytes, ...]) -> bool:
    encoded = digits(word)
    if len(signature) != len(encoded) or len(public) != len(encoded):
        return False
    if any(not isinstance(value, bytes) or len(value) != 32 for value in signature):
        return False
    return all(walk(context, role, j, value, digit, 15) == endpoint
               for j, (value, digit, endpoint) in enumerate(zip(signature, encoded, public)))


def verify(context: bytes, m: int, mappings: list[list[int]], public: list[tuple[bytes, ...]],
           candidate: bytes, packet: list[tuple[int, tuple[bytes, ...]]]) -> bool:
    n = len(mappings)
    q = 2 * ((n - 1) // 3) + 1
    roles = [i for i, _ in packet]
    if (len(candidate) != m or len(packet) != q or roles != sorted(set(roles))
            or any(i < 0 or i >= n for i in roles)):
        return False
    return all(verify_word(context, i, public[i], selected(candidate, mappings[i]), signature)
               for i, signature in packet)


def fixture(n: int, m: int, label: bytes, d: int | None = None):
    maps = layout(n, m, d)
    keys = [FixtureKey(label, i, len(row)) for i, row in enumerate(maps)]
    return maps, keys, [key.public for key in keys]


def layout_checks() -> list[dict]:
    out = []
    message = bytes((j * 17 + 3) % 256 for j in range(32))
    for n in (4, 7, 10, 25, 70, 208):
        context = b'layout/' + n.to_bytes(4, 'big')
        maps, keys, public = fixture(n, 32, context)
        f, d = (n - 1) // 3, len(maps[0])
        assert len(set(x for row in maps for x in row)) == n * d
        assert (f + 1) * d >= 32
        signatures = [key.sign(selected(message, row)) for key, row in zip(keys, maps)]
        packet = list(enumerate(signatures))[:2 * f + 1]
        assert verify(context, 32, maps, public, message, packet)
        points = [x for row in maps[:f + 1] for x in row][:32]
        assert interpolate(points, [evaluate(message, x) for x in points]) == message
        assert not verify(context + b'/wrong', 32, maps, public, message, packet)
        assert not verify(context, 32, maps, public, message, packet[:-1])
        assert not verify(context, 32, maps, public, message, [packet[0]] + packet[:-1])
        assert not verify(context, 32, maps, public, message[:-1], packet)
        changed = list(packet)
        changed[0] = (changed[0][0], (b'bad-length',) + changed[0][1][1:])
        assert not verify(context, 32, maps, public, message, changed)
        try:
            keys[0].sign(selected(message, maps[0]))
            raise AssertionError('reuse accepted')
        except ValueError:
            pass
        out.append(dict(n=n, f=f, m=32, d=d, code_length=n * d,
                        minimum_honest_coordinates=(f + 1) * d,
                        nibble_chains_per_share=len(digits(bytes(d))),
                        byte_chains_per_share=len(digits(bytes(d), 8)),
                        accepted_packet_bytes=sum(len(sig) * 32 for _, sig in packet)))
    return out


def exhaustive_small() -> dict:
    checks = 0
    for original in (bytes((0, 1)), bytes((7, 11))):
        context = b'exhaustive/' + original
        maps, keys, public = fixture(4, 2, context)
        honest = [key.sign(selected(original, row)) for key, row in zip(keys, maps)]
        for pair in product(range(16), repeat=2):
            candidate = bytes(pair)
            for corrupt in range(4):
                for quorum in combinations(range(4), 3):
                    packet = [(i, keys[i].corrupt_sign(selected(candidate, maps[i]))
                               if i == corrupt else honest[i]) for i in quorum]
                    assert verify(context, 2, maps, public, candidate, packet) == (candidate == original)
                    checks += 1
    return dict(originals=2, candidate_messages_per_original=256,
                corrupt_sets=4, quorums=4, packet_checks=checks,
                scope='enumerated fixture message space, not all GF(256)^2 messages')


def counterexamples() -> dict:
    context = b'below-coordinate-threshold'
    maps, keys, public = fixture(4, 32, context, d=15)
    original = bytes(range(32))
    points = maps[0] + maps[1]
    delta = vanishing(points) + [0]
    target = bytes(x ^ y for x, y in zip(original, delta))
    assert len(target) == 32 and target != original
    assert all(evaluate(delta, x) == 0 for x in points)
    honest = [keys[i].sign(selected(original, maps[i])) for i in range(3)]
    packet = [(0, honest[0]), (1, honest[1]), (3, keys[3].sign(selected(target, maps[3])))]
    assert verify(context, 32, maps, public, target, packet)

    context = b'outside-common-input-premise'
    maps, keys, public = fixture(4, 4, context)
    target = bytes((8, 19, 22, 47))
    originals, packet = [], []
    for i in (0, 1):
        delta = vanishing(maps[i]) + [0]
        different = bytes(x ^ y for x, y in zip(target, delta))
        assert different != target
        originals.append(different)
        packet.append((i, keys[i].sign(selected(different, maps[i]))))
    assert originals[0] != originals[1]
    packet.append((3, keys[3].sign(selected(target, maps[3]))))
    assert verify(context, 4, maps, public, target, packet)
    return dict(below_threshold=dict(m=32, d=15, honest_coordinates=30,
                                    different_common_message_accepted=True),
                outside_common_input=dict(m=4, d=2, two_honest_messages_distinct=True,
                                          unsigned_candidate_accepted=True),
                forged_honest_authenticated_words=0,
                scope='first violates coordinate threshold; second violates common-input premise')


def random_bounds(m: int = 32, confidence: int = 128) -> list[dict]:
    count = comb(3 * m, m - 1)
    out = []
    for d in (2, 3, 4, 5, 10, 21):
        p = Fraction(comb(m - 1, d), comb(3 * m, d))
        beta = Fraction(27, 4) * p * (1 - p) ** 2
        assert 0 < p < Fraction(1, 3) and 0 < beta < 1

        def qualifies(f):
            n = 3 * f + 1
            return count ** 3 * pow(beta.numerator, n) * (1 << (3 * confidence)) <= pow(beta.denominator, n)

        high = 1
        while not qualifies(high):
            high *= 2
        low = 0
        while high - low > 1:
            middle = (low + high) // 2
            if qualifies(middle):
                high = middle
            else:
                low = middle
        assert qualifies(high) and (high == 1 or not qualifies(high - 1))
        n, h = 3 * high + 1, high + 1
        a, b, den = p.numerator, p.denominator - p.numerator, p.denominator
        term = comb(n, h) * pow(a, h) * pow(b, n - h)
        tail = term
        for k in range(h, n):
            numerator, divisor = term * (n - k) * a, (k + 1) * b
            term, remainder = divmod(numerator, divisor)
            assert remainder == 0
            tail += term
        exact_union = Fraction(count * tail, pow(den, n))
        assert exact_union <= Fraction(1, 1 << confidence)
        # Exact binomial tail must also obey the weaker threshold-1/3 Chernoff bound.
        assert exact_union ** 3 <= count ** 3 * beta ** n
        bits = (exact_union.denominator // exact_union.numerator).bit_length() - 1
        out.append(dict(d=d, n=n, f=high, confidence_bits=confidence,
                        certified_exact_union_bits_at_least=bits,
                        selection='smallest f certified by the stated cubed Chernoff bound',
                        exact_without_replacement_probability=[p.numerator, p.denominator]))
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    assert all(mul(x, power(x, 254)) == 1 for x in range(1, 256))
    report = dict(layouts=layout_checks(), exhaustive=exhaustive_small(),
                  counterexamples=counterexamples(), refined_random_bounds=random_bounds(),
                  scope='coded coordinate authentication with known one-time public keys',
                  secure_keys=False, standardized_signature_implementation=False,
                  cryptographic_security_test=False, full_transparency_log=False,
                  performance_experiment=False)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
