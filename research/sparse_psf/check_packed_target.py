"""Independent finite compaction and framing checks, not security or timings."""

from collections import Counter
from dataclasses import replace
from hashlib import sha256
import json
import random

from .check_word_verifier import inspect_planes, packed, scalar_decode
from .packed_target import compact_payload, compact_schedule, counter_target, first_accepted, frame
from .target_codec import decode_candidates
from .word_verifier import Planes, Words, setup


def scalar_compress(value, mask, width):
    result, count = 0, 0
    for i in range(width):
        if mask >> i & 1:
            result |= ((value >> i) & 1) << count
            count += 1
    return result


def check_masks(counts):
    words = Words(8)
    for mask in range(256):
        moves, count = compact_schedule(words, mask, 255)
        assert count == mask.bit_count()
        for value in range(256):
            assert compact_payload(words, value, mask, moves) == scalar_compress(value, mask, 8)
            counts['exhaustive_mask_payload_pairs'] += 1
    rng = random.Random(1430553)
    for width in (16, 32, 64, 128):
        words = Words(width)
        for active_count in (1, width // 2 + 1, width - 1, width):
            active = (1 << active_count) - 1
            masks = [0, active, 1, active >> 1, active & int('10' * (width // 2), 2)]
            masks += [rng.getrandbits(width) & active for _ in range(16)]
            for mask in masks:
                moves, count = compact_schedule(words, mask, active)
                assert count == mask.bit_count()
                for value in (0, words.full, rng.getrandbits(width), rng.getrandbits(width)):
                    assert compact_payload(words, value, mask, moves) == scalar_compress(value, mask, width)
                    counts['wide_partial_mask_payload_pairs'] += 1


def check_converters(counts):
    rng = random.Random(453032)
    for d in (2, 4, 8, 16, 32, 64, 128):
        for q in (3, 17, 257):
            bits = (q - 1).bit_length()
            cases = [[q] * (4 * d), [0] * (4 * d),
                     [q] * (3 * d) + [i % q for i in range(d)],
                     [q] * (3 * d + 1) + [i % q for i in range(d - 1)],
                     [i % q if i % 3 == 0 else q for i in range(4 * d)],
                     [rng.randrange(1 << bits) for _ in range(4 * d)]]
            for width in (8, 16, 64, 512):
                for values in cases:
                    engine = Planes(4 * d, q, Words(width))
                    actual, accepted = first_accepted(engine, packed(engine, values), d)
                    reference = decode_candidates(q, d, values)
                    assert accepted == reference.accepted
                    observed = inspect_planes(engine, actual)
                    assert observed[:d] == list(reference.coefficients)
                    assert not any(observed[d:])
                    ceiling = 64 * engine.chunks * (bits + width.bit_length()) ** 2
                    assert engine.words.alu <= ceiling
                    counts['converter_vectors'] += 1
                    counts['converter_fallbacks'] += not accepted


def check_hashes(counts):
    params = setup(128, 257, 12, 10000)
    key, context = b'k' * 219, b'role-7/log-A/schema-3'
    transcripts = []

    def recording(data):
        transcripts.append(data)
        return sha256(data)

    message = b'payload' * 1000
    raw, ledger = counter_target(message, params, key, context, recording)
    assert ledger['prehash_calls'] == 3
    assert ledger['block_calls'] == (4 * 128 * 9 + 255) // 256
    assert ledger['hash_calls'] == len(transcripts)
    assert ledger['hash_input_bytes'] == sum(map(len, transcripts))
    assert ledger['block_input_bytes'] == sum(map(len, transcripts[3:]))
    assert len(set(transcripts)) == len(transcripts)
    assert len(set(map(len, transcripts[3:]))) == 1
    # Independently reconstruct the canonical framed transcript.
    descriptor = str((128, 257, 12, 10000)).encode('ascii')

    def reference_frame(tag, *fields):
        output = bytearray()
        for field in (tag,) + fields:
            output.extend(len(field).to_bytes(8, 'big'))
            output.extend(field)
        return bytes(output)

    pid = sha256(reference_frame(b'packed-psf-params-v1', descriptor)).digest()
    kid = sha256(reference_frame(b'packed-psf-key-v1', pid, key)).digest()
    digest = sha256(reference_frame(b'packed-psf-statement-v1', pid, kid, context, message)).digest()
    expected = b''.join(sha256(reference_frame(b'packed-psf-target-v1', pid, kid, digest,
                                              j.to_bytes(8, 'big'))).digest()
                        for j in range(ledger['block_calls']))
    assert raw == expected[:len(raw)]
    _, longer = counter_target(message + b'x' * 1000, params, key, context)
    assert longer['hash_input_bytes'] - ledger['hash_input_bytes'] == 1000
    assert longer['block_input_bytes'] == ledger['block_input_bytes']
    for changed in ((message + b'x', params, key, context),
                    (message, params, key + b'x', context),
                    (message, params, key, context + b'x'),
                    (message, replace(params, norm_bound=10001), key, context)):
        assert counter_target(*changed)[0] != raw
        counts['context_mutation_target_changes'] += 1
    assert frame(b'a', b'bc') != frame(b'ab', b'c')
    assert frame(b'a', b'b', b'c') != frame(b'a', b'bc')
    # A short target stream has the exact canonical byte length.
    short = setup(2, 17, 8, 1000)
    small, _ = counter_target(b'partial', short, b'key')
    assert len(small) == 5 and len(scalar_decode(small, 8, 5)) == 8
    counts['hash_accounting_and_frame_checks'] += 1
    return ledger


def main():
    counts = Counter()
    check_masks(counts)
    check_converters(counts)
    ledger = check_hashes(counts)
    print(json.dumps(dict(counts=counts, example_cold_hash_ledger=ledger,
                         scalar_decoding_in_component=False, performance_experiments=0,
                         security_reduction_tested=False), indent=2))


if __name__ == '__main__':
    main()
