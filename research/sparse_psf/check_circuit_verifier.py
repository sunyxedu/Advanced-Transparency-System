"""Exact circuit, modular and full-equation checks; deliberately insecure toys.

Run python3 -m research.sparse_psf.check_circuit_verifier. Gate counts are
logical implementation evidence, not a throughput or secure-parameter study.
"""

from collections import Counter
from math import isqrt
import json
import random

from .check_word_verifier import convolution, inspect_planes, packed, rejects, scalar_decode
from .circuit_verifier import verify
from .multiplication_circuit import CircuitPlanes, compile_multiplier, setup_modular
from .packed_target import counter_target
from .target_codec import decode_candidates
from .word_verifier import Words, encode_planes, product, setup, transform


def lane_bits(values, width):
    return tuple(sum(((value >> bit) & 1) << lane for lane, value in enumerate(values))
                 for bit in range(width))


def unpack_lanes(planes, count):
    return [sum(((plane >> lane) & 1) << bit for bit, plane in enumerate(planes))
            for lane in range(count)]


def check_circuits(counts):
    rng, ledgers = random.Random(90342), []
    for bits in (1, 2, 3, 4, 5, 8, 12, 16):
        circuit = compile_multiplier(bits)
        assert circuit.auxiliary_prime > bits
        assert (circuit.auxiliary_prime - 1) % circuit.transform_length == 0
        for i, (_, a, b) in enumerate(circuit.gates):
            assert 0 <= a < 2 + 2 * bits + i and 0 <= b < 2 + 2 * bits + i
        assert len(circuit.gates) < 2048 * circuit.transform_length * (circuit.transform_length.bit_length()) ** 3
        if bits <= 4:
            pairs = [(x, y) for x in range(1 << bits) for y in range(1 << bits)]
        else:
            top = (1 << bits) - 1
            pairs = [(0, 0), (0, top), (top, 0), (top, top), (top, 1), (1, top)]
            pairs += [(rng.randrange(1 << bits), rng.randrange(1 << bits)) for _ in range(58)]
        words = Words(64)
        for start in range(0, len(pairs), 64):
            batch = pairs[start:start + 64]
            left, right = zip(*batch)
            actual = circuit.evaluate(words, lane_bits(left, bits), lane_bits(right, bits),
                                      (1 << len(batch)) - 1)
            assert unpack_lanes(actual, len(batch)) == [x * y for x, y in batch]
            assert all(not (plane >> len(batch)) for plane in actual)
            counts['exact_unsigned_products'] += len(batch)
        counts['compiled_multiplication_circuits'] += 1
        ledgers.append(dict(bits=bits, auxiliary_prime=circuit.auxiliary_prime,
                            gates=len(circuit.gates), wires=circuit.wire_count))
        print(json.dumps({'progress': 'circuit', **ledgers[-1]}), flush=True)
    return ledgers


def check_modular(counts):
    rng, cache = random.Random(125732), {}
    for q in (3, 5, 17, 97, 257):
        circuits = setup_modular(q)
        cache[q] = circuits
        pairs = ([(x, y) for x in range(q) for y in range(q)] if q <= 17 else
                 [(0, 0), (q - 1, q - 1), (1, q - 1), (q - 1, 1)]
                 + [(rng.randrange(q), rng.randrange(q)) for _ in range(124)])
        for start in range(0, len(pairs), 64):
            batch = pairs[start:start + 64]
            n = 1 << (len(batch) - 1).bit_length()
            left = [x for x, _ in batch] + [0] * (n - len(batch))
            right = [y for _, y in batch] + [0] * (n - len(batch))
            engine = CircuitPlanes(n, q, Words(32), circuits, 32)
            result = engine.mod_multiply(packed(engine, left), packed(engine, right))
            assert inspect_planes(engine, result) == [x * y % q for x, y in zip(left, right)]
            counts['exact_modular_products'] += len(batch)
        print(json.dumps({'progress': 'modular', 'q': q}), flush=True)
    # Integer reciprocal reduction edge cases independent of the circuit oracle.
    corrections = 0
    for q in (3, 5, 17, 97, 257):
        bits, mu = cache[q].bits, cache[q].reciprocal
        for x in range(q * q):
            qhat = (x * mu) >> (2 * bits)
            remainder = x - qhat * q
            assert 0 <= x // q - qhat <= 1 and 0 <= remainder < 2 * q
            assert (remainder - q if remainder >= q else remainder) == x % q
            corrections += remainder >= q
            counts['reciprocal_integer_identities'] += 1
    assert corrections
    counts['reciprocal_correction_cases'] = corrections
    rejects(CircuitPlanes, 8, 17, Words(8), cache[17], 8)
    rejects(CircuitPlanes, 8, 17, Words(32), cache[5], 32)
    counts['address_and_parameter_rejections'] += 2
    return cache


def check_full(counts, circuits):
    rng, ledgers = random.Random(601779), []
    for d in (2, 4, 8):
        q, bound = 17, 2 * d * 8 ** 2
        k = 2 + isqrt(bound).bit_length()
        params = setup(d, q, k, bound)
        public = [rng.randrange(q) for _ in range(d)]
        key = encode_planes(public, 5)
        message, context = b'own-replayed-source-root/' + bytes([d]), b'role-2/log-A/schema-1'
        raw, hashes = counter_target(message, params, key, context)
        target = decode_candidates(q, d, scalar_decode(raw, 4 * d, 5)).coefficients
        first = [rng.randrange(-2, 3) for _ in range(d)]
        expected = convolution(public, first, q)
        second = [(a - b + 8) % q - 8 for a, b in zip(expected, target)]
        signed = first + second
        assert sum(x * x for x in signed) <= bound
        signature = encode_planes([x % (1 << k) for x in signed], k)
        for width in (32, 64):
            engine = CircuitPlanes(2 * d, q, Words(min(width, max(8, 4 * d))), circuits, width)
            values = [rng.randrange(q) for _ in range(2 * d)]
            transformed = transform(engine, packed(engine, values), params)
            assert inspect_planes(engine, transform(engine, transformed, params, True)) == values
            vector = product(engine, packed(engine, public + [0] * d),
                             packed(engine, [x % q for x in first] + [0] * d), params)
            assert inspect_planes(engine, vector)[:d] == expected
            counts['outer_ntt_quadratic_product_checks'] += 1
            ok, ledger = verify(params, circuits, key, signature, message, width, context)
            assert ok and all(ledger[name] == value for name, value in hashes.items())
            counts['complete_equation_norm_checks'] += 1
            ledgers.append(dict(degree=d, **ledger))
        # One representative physical width suffices for malformed contexts.
        assert not verify(params, circuits, key, signature, message + b'changed', 32, context)[0]
        assert not verify(params, circuits, key, signature, message, 32, context + b'changed')[0]
        changed = signed[:]
        changed[d] += 1
        altered = encode_planes([x % (1 << k) for x in changed], k)
        assert not verify(params, circuits, key, altered, message, 32, context)[0]
        changed = signed[:]
        changed[0] += (((1 << (k - 1)) - 1 - changed[0]) // q) * q
        assert (changed[0] - first[0]) % q == 0 and sum(x * x for x in changed) > bound
        large = encode_planes([x % (1 << k) for x in changed], k)
        ok, ledger = verify(params, circuits, key, large, message, 32, context)
        assert not ok and not ledger['norm_accepted']
        counts['message_context_equation_norm_rejections'] += 4
        rejects(verify, params, circuits, key, signature + b'\x00', message, 32, context)
        badkey = encode_planes([q] + public[1:], 5)
        rejects(verify, params, circuits, badkey, signature, message, 32, context)
        counts['length_residue_rejections'] += 2
        if d == 2:
            badkey = bytearray(key); badkey[-1] |= 128
            rejects(verify, params, circuits, bytes(badkey), signature, message, 32, context)
            counts['key_padding_rejections'] += 1
        print(json.dumps({'progress': 'full', 'degree': d}), flush=True)
    return ledgers


def main():
    counts = Counter()
    multipliers = check_circuits(counts)
    cache = check_modular(counts)
    ledgers = check_full(counts, cache[17])
    print(json.dumps(dict(counts=counts, multiplier_ledgers=multipliers, verifier_ledgers=ledgers,
                         implemented_circuit_bound='O(r log^3(r+2))',
                         faster_published_circuit_implemented=False,
                         secure_parameters_or_sampler=False, toy_preimages_publicly_forgeable=True,
                         performance_experiments=0, full_log_protocol=False), indent=2), flush=True)


if __name__ == '__main__':
    main()
