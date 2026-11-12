"""Independent finite checks for the word-parallel verifier, not benchmarks.

Run: python3 -m research.sparse_psf.check_word_verifier
The public toy preimages below are deliberately forgeable and NOT signatures
at a secure SIS norm. They test only canonical encoding, the equation and the
integer norm, with actual finite SHA-256 target blocks.
"""

from collections import Counter
from dataclasses import replace
from math import isqrt
import json
import random

from .target_codec import decode_candidates
from .word_verifier import (
    Planes, Words, copy_prefix, counter_target, encode_planes, first_accepted,
    product, setup, transform, verify,
)


def scalar_decode(raw, count, bits, signed=False):
    result = []
    for i in range(count):
        value = 0
        for bit in range(bits):
            at = bit * count + i
            value |= ((raw[at // 8] >> (at % 8)) & 1) << bit
        if signed and value & (1 << (bits - 1)):
            value -= 1 << bits
        result.append(value)
    return result


def inspect_planes(engine, planes):
    """Scalar observation oracle; never part of the verifier's counted path."""
    return [sum(((plane[i // engine.words.width] >> (i % engine.words.width)) & 1) << bit
                for bit, plane in enumerate(planes)) for i in range(engine.n)]


def packed(engine, values, bits=None):
    bits = engine.bits if bits is None else bits
    return engine.decode(encode_planes(values, bits), len(values), bits)


def convolution(a, b, modulus):
    result = [0] * len(a)
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            index = i + j
            result[index % len(a)] += x * y * (-1 if index >= len(a) else 1)
    return [x % modulus for x in result]


def rejects(call, *args):
    try:
        call(*args)
    except ValueError:
        return
    raise AssertionError("malformed input accepted")


def check_arithmetic(counts):
    rng = random.Random(98364)
    for modulus in (3, 5, 17, 97, 257):
        for n in (2, 8, 32):
            for width in (8, 16, 64):
                engine = Planes(n, modulus, Words(width))
                trials = [(0, 0), (0, modulus - 1), (modulus - 1, 0),
                          (modulus - 1, modulus - 1)]
                trials += [(rng.randrange(modulus), rng.randrange(modulus)) for _ in range(6)]
                for x, y in trials:
                    a = [(x + i) % modulus for i in range(n)]
                    b = [(y - 2 * i) % modulus for i in range(n)]
                    pa, pb = packed(engine, a), packed(engine, b)
                    assert inspect_planes(engine, engine.mod_add(pa, pb)) == [(x + y) % modulus for x, y in zip(a, b)]
                    assert inspect_planes(engine, engine.mod_subtract(pa, pb)) == [(x - y) % modulus for x, y in zip(a, b)]
                    assert inspect_planes(engine, engine.mod_multiply(pa, pb)) == [x * y % modulus for x, y in zip(a, b)]
                    stride = 1
                    while stride < n:
                        assert inspect_planes(engine, engine.permute(pa, stride)) == [a[i ^ stride] for i in range(n)]
                        counts['xor_partner_vectors'] += 1
                        stride *= 2
                    counts['arithmetic_vectors'] += 1
                k = engine.bits + 3
                signed = [rng.randrange(-(1 << (k - 1)), 1 << (k - 1)) for _ in range(n)]
                signed[0] = -(1 << (k - 1))
                raw = encode_planes([x % (1 << k) for x in signed], k)
                data = engine.decode(raw, n, k)
                assert scalar_decode(raw, n, k, True) == signed
                assert inspect_planes(engine, engine.signed_modulo(data, pow(2, k, modulus))) == [x % modulus for x in signed]
                expected_norm = sum(x * x for x in signed)
                norm = engine.norm(data)
                assert inspect_planes(engine, norm) == [expected_norm] * n
                assert engine.first_lane_leq(norm, expected_norm)
                assert not engine.first_lane_leq(norm, expected_norm - 1)
                counts['signed_and_exact_norm_vectors'] += 1


def check_transforms(counts):
    rng = random.Random(9931)
    for d in (2, 4, 8, 16, 32, 64, 128):
        parameters = setup(d, 257, 12, 100000)
        for width in (16, 32, 128, 512):
            engine = Planes(2 * d, 257, Words(min(width, max(8, 4 * d))))
            values = [rng.randrange(257) for _ in range(2 * d)]
            vector = packed(engine, values)
            transformed = transform(engine, vector, parameters)
            assert inspect_planes(engine, transform(engine, transformed, parameters, True)) == values
            # Direct finite-field evaluation with explicit bit reversal.
            degree_bits = (2 * d).bit_length() - 1
            expected = [sum(x * pow(parameters.root, i * j, 257) for i, x in enumerate(values)) % 257
                        for j in range(2 * d)]
            reversed_indices = [int(f'{j:0{degree_bits}b}'[::-1], 2) for j in range(2 * d)]
            assert inspect_planes(engine, transformed) == [expected[j] for j in reversed_indices]
            a, b = [rng.randrange(257) for _ in range(d)], [rng.randrange(257) for _ in range(d)]
            actual = product(engine, packed(engine, a + [0] * d), packed(engine, b + [0] * d), parameters)
            assert inspect_planes(engine, actual)[:d] == convolution(a, b, 257)
            counts['transform_and_quadratic_product_fixtures'] += 1


def check_converter(counts):
    rng = random.Random(190553)
    for d in (2, 4, 8, 16, 32, 64):
        for modulus in (3, 17, 257):
            bits = (modulus - 1).bit_length()
            cases = [[modulus] * (4 * d), [0] * (4 * d),
                     [modulus] * (3 * d) + list(range(d)),
                     [modulus if i % 3 else i % modulus for i in range(4 * d)],
                     [rng.randrange(1 << bits) for _ in range(4 * d)]]
            cases[2] = [modulus] * (3 * d) + [i % modulus for i in range(d)]
            for width in (16, 64, 512):
                engine = Planes(4 * d, modulus, Words(min(width, max(8, 4 * d))))
                for values in cases:
                    reference = decode_candidates(modulus, d, values)
                    packed_values = packed(engine, values)
                    result, accepted = first_accepted(engine, packed_values, d)
                    assert accepted == reference.accepted
                    assert tuple(inspect_planes(engine, result)[:d]) == reference.coefficients
                    destination = Planes(2 * d, modulus, engine.words)
                    prefix = copy_prefix(engine, result, destination, d)
                    assert inspect_planes(destination, prefix) == list(reference.coefficients) + [0] * d
                    counts['stable_converter_vectors'] += 1
                    counts['converter_failures_observed'] += not accepted


def check_full_verifier(counts):
    rng = random.Random(590043)
    ledgers = []
    for d in (2, 8, 32, 128):
        bound = 2 * d * 96 ** 2
        k = 2 + isqrt(bound).bit_length()
        parameters = setup(d, 257, k, bound)
        public = [rng.randrange(257) for _ in range(d)]
        public_key = encode_planes(public, 9)
        message = b'role-0/source-block/schema-1/' + bytes([d]) + b'\x00' * (d // 2)
        raw, hash_counts = counter_target(message, parameters, public_key)
        candidates = scalar_decode(raw, 4 * d, 9)
        target = decode_candidates(257, d, candidates).coefficients
        first = [rng.randrange(-2, 3) for _ in range(d)]
        multiplication = convolution(public, first, 257)
        second = [(x - y + 128) % 257 - 128 for x, y in zip(multiplication, target)]
        signed = first + second
        assert sum(x * x for x in signed) <= bound
        signature = encode_planes([x % (1 << k) for x in signed], k)
        for width in (16, 32, 128, 512):
            accepted, ledger = verify(parameters, public_key, signature, message, width)
            assert accepted and ledger['hash_calls'] == hash_counts['hash_calls']
            assert ledger['hash_calls'] == (4 * d * 9 + 255) // 256
            ceiling = (4 * d + ledger['effective_word_width'] - 1) // ledger['effective_word_width']
            bound_alu = 4096 * ceiling * (9 + k + (4 * d).bit_length()) ** 3
            assert ledger['alu'] <= bound_alu
            assert ledger['word_loads'] <= bound_alu
            ledgers.append(dict(degree=d, physical_word_width=width, **ledger))
            counts['complete_valid_equation_norm_checks'] += 1
            assert not verify(parameters, public_key, signature, message + b'changed', width)[0]
            changed = signed[:]
            changed[d] += 1
            bad_signature = encode_planes([x % (1 << k) for x in changed], k)
            assert not verify(parameters, public_key, bad_signature, message, width)[0]
            # Preserve the modular equation but make the INTEGER norm too big.
            changed = signed[:]
            changed[0] = ((1 << (k - 1)) - 1) // 257 * 257 + first[0]
            if changed[0] >= 1 << (k - 1):
                changed[0] -= 257
            assert (changed[0] - first[0]) % 257 == 0
            assert sum(x * x for x in changed) > bound
            large = encode_planes([x % (1 << k) for x in changed], k)
            ok, trace = verify(parameters, public_key, large, message, width)
            assert not ok and not trace['norm_accepted']
            counts['message_equation_norm_mutations_rejected'] += 3
            rejects(verify, parameters, public_key, signature + b'\x00', message, width)
            malformed = public[:]
            malformed[0] = 257
            rejects(verify, parameters, encode_planes(malformed, 9), signature, message, width)
            counts['length_residue_rejections'] += 2
    # A short non-byte-aligned key must reject nonzero padding too.
    params = setup(2, 17, 8, 1000)
    key = bytearray(encode_planes([1, 2], 5)); key[-1] |= 128
    rejects(verify, params, bytes(key), encode_planes([0] * 4, 8), b'padding', 16)
    counts['padding_rejections'] += 1
    rejects(verify, params, encode_planes([1, 2], 5), encode_planes([0] * 4, 8), b'width', 12)
    counts['physical_width_rejections'] += 1
    return ledgers


def main():
    counts = Counter()
    check_arithmetic(counts)
    check_transforms(counts)
    check_converter(counts)
    ledgers = check_full_verifier(counts)
    print(json.dumps(dict(counts=counts, logical_ledgers=ledgers,
                         exact_integer_norm=True, whole_vector_scalar_decoding_in_verifier=False,
                         public_setup_tables_charged_separately=True,
                         toy_preimages_publicly_forgeable=True,
                         secure_signature_or_sampler_implemented=False,
                         full_log_protocol=False, performance_experiments=0), indent=2))


if __name__ == '__main__':
    main()
