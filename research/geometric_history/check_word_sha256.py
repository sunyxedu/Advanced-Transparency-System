"""Execute real hash instructions; report counts, not timings or proofs."""

from hashlib import sha256
import json
from random import Random

from .counted_history import leaf_hash
from .check_recomputed_lde import rejected
from .word_sha256 import SHA256Program


def main():
    rng = Random(2026111503)
    counts = dict(hash_executions=0, raw_leaf_executions=0, wrong_digest_rejections=0,
                  malformed_byte_rejections=0, length_rejections=0,
                  capacity_padding_cases=0, high_digest_rejections=0,
                  raw_substitution_rejections=0, bound_checks=0,
                  program_length_checks=0, malformed_profile_rejections=0,
                  native_instructions=0, large_capacity_profiles=0)
    profiles, program_lengths = [], {}

    def execute(profile, inputs, expected_flag, length=None):
        run = profile.program.run(inputs, profile.step_bound())
        assert run.halted and run.state[1] == expected_flag
        assert run.steps == sum(dict(run.opcodes).values())
        if length is not None:
            assert run.steps <= profile.step_bound(length)
            counts['bound_checks'] += 1
        assert run.execution is None
        counts['native_instructions'] += run.steps
        return run

    known = ((b'', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'),
             (b'abc', 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'))
    for raw, digest in known:
        assert sha256(raw).hexdigest() == digest
    cases = [b'', b'abc', bytes(range(256)), b'\x00\xff\x80\x01' * 70]
    cases += [bytes(rng.randrange(256) for _ in range(n))
              for n in (1, 3, 54, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 513)]
    for width in (32, 40, 64, 128):
        for raw in cases:
            profile = SHA256Program(width, len(raw) + 5)
            expected = sha256(raw).digest()
            inputs = profile.inputs(raw, expected)
            run = execute(profile, inputs, 1, len(raw))
            assert profile.digest(run) == expected
            counts['hash_executions'] += 1
            key = (width, None)
            if key in program_lengths:
                assert program_lengths[key] == len(profile.program.program)
                counts['program_length_checks'] += 1
            program_lengths[key] = len(profile.program.program)
            if len(raw) in (0, 56, 513):
                profiles.append(dict(mode='SHA-256', width=width, bytes=len(raw),
                                     bound=profile.step_bound(len(raw)),
                                     **profile.expanded_counts(run.steps)))
        profile = SHA256Program(width, 8)
        inputs = profile.inputs(b'abc', sha256(b'abc').digest())
        altered = list(inputs); altered[1] ^= 1
        execute(profile, tuple(altered), 0, 3)
        counts['wrong_digest_rejections'] += 1
        altered = list(inputs); altered[9] = 256
        execute(profile, tuple(altered), 0)
        counts['malformed_byte_rejections'] += 1
        for length in (9, 1 << (width - 1), (1 << width) - 1):
            altered = list(inputs); altered[0] = length
            execute(profile, tuple(altered), 0)
            counts['length_rejections'] += 1
        altered = list(inputs); altered[-1] = (1 << width) - 1
        execute(profile, tuple(altered), 1, 3)
        counts['capacity_padding_cases'] += 1
        if width > 32:
            altered = list(inputs); altered[1] ^= 1 << 32
            execute(profile, tuple(altered), 0, 3)
            counts['high_digest_rejections'] += 1
    for context in ('', 'source-context', 'quote"\\\n雪'):
        for width in (32, 64):
            for raw in (b'', b'a,b|value', bytes(range(256)), b'\x00\xff' * 31):
                profile = SHA256Program(width, len(raw) + 3, context)
                expected = bytes.fromhex(leaf_hash(context, 'raw', raw.hex()))
                inputs = profile.inputs(raw, expected)
                run = execute(profile, inputs, 1, len(raw))
                assert profile.digest(run) == expected
                counts['raw_leaf_executions'] += 1
                key = (width, context)
                if key in program_lengths:
                    assert program_lengths[key] == len(profile.program.program)
                    counts['program_length_checks'] += 1
                program_lengths[key] = len(profile.program.program)
                if context == 'source-context' and len(raw) in (0, 256):
                    profiles.append(dict(mode='raw-leaf', width=width, bytes=len(raw),
                                         bound=profile.step_bound(len(raw)),
                                         **profile.expanded_counts(run.steps)))
                if raw:
                    altered = list(inputs); altered[9] ^= 1
                    execute(profile, tuple(altered), 0, len(raw))
                    counts['raw_substitution_rejections'] += 1
                    altered = list(inputs); altered[9] = 256
                    execute(profile, tuple(altered), 0)
                    counts['malformed_byte_rejections'] += 1
    # Only construct profiles: no huge RAM, input or assignment is allocated.
    # Program size is independent of capacity, including the raw hex buffer.
    for context in (None, 'source-context'):
        large = SHA256Program(64, 1 << 32, context)
        assert len(large.program.program) == program_lengths[(64, context)]
        assert large.program.cells > 1 << 32
        counts['large_capacity_profiles'] += 1
    for action in (
        lambda: SHA256Program(31, 1),
        lambda: SHA256Program(True, 1),
        lambda: SHA256Program(32, -1),
        lambda: SHA256Program(32, 1 << 31),
        lambda: SHA256Program(128, 1 << 61),
        lambda: SHA256Program(32, 1, b'context'),
        lambda: profile.inputs(b'x' * (profile.capacity + 1), b'0' * 32),
        lambda: profile.inputs(b'x', b'0' * 31),
        lambda: profile.step_bound(-1),
        lambda: profile.step_bound(profile.capacity + 1),
        lambda: profile.expanded_counts(-1),
    ):
        counts['malformed_profile_rejections'] += rejected(action)
    print(json.dumps(dict(counts=counts, profiles=profiles), sort_keys=True))


if __name__ == '__main__':
    main()
