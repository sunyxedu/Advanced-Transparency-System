"""Check concrete source execution, ordered-map routing and independently encoded old RFC heads."""

import argparse
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import random
import subprocess
from tempfile import TemporaryDirectory

from check_rfc_catalog_argument import frame, oracle
from rfc_belt_argument import Batch, SOURCE, SOURCE_HASH, encode_increment
from rfc_belt_index import BeltIndex, GENESIS, verify_query
from rfc_catalog_argument import MidenArgument
from rfc_catalog_query import Query


def guest(vm, work, public, tape, expected=None):
    private, output = work/'test.inputs', work/'test.outputs'
    private.write_text(json.dumps({**public, 'advice_stack': list(map(str, tape))}))
    result = subprocess.run([vm.executable, 'run', SOURCE, '-i', private, '-o', output],
                            capture_output=True, text=True)
    if expected is None:
        assert result.returncode and 'Failed to execute program' in result.stderr, result.stderr
    else:
        assert result.returncode == 0, result.stderr
        assert json.loads(output.read_text()) == expected


def fixtures():
    # Exercise new split above, below and inside an existing crit-bit route,
    # duplicate labels, existing leaves and the full range of key bits.
    rows = [b'', b'\xfftruncated', frame([0, 0], b'z'), frame([1, 1 << 31]),
            frame([0x40000000, 2]), frame([0xffffffff, 0, 7, 7]), frame([0x80000001]),
            frame([7, 3, 6]), frame([5, 6, 7]), frame([0, 0x40000000])]
    rng = random.Random(8763)
    for size in (1, 54, 55, 56, 63, 64, 65, 119, 127, 129, 480):
        rows.append(b'\0'+rng.randbytes(size-1))
    return rows


def check(vm, proof_out=None):
    records = fixtures()
    index = BeltIndex()
    states, steps = [GENESIS], []
    for raw in records:
        steps.append((raw, index.append(raw)))
        states.append(index.state)
    intervals = [(i, i+1) for i in range(len(records))]+[(0, 5), (4, 9), (9, 16)]
    rejected = 0
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        vm.compile_pinned(SOURCE, SOURCE_HASH, work/'source.mast')
        for start, end in intervals:
            batch = Batch(states[start], steps[start:end])
            assert batch.claim.after == states[end].digest()
            guest(vm, work, batch.claim.inputs(), batch.tape, batch.claim.outputs())
        # A detached state opening, permutation and chronological cut all have
        # independently known tape boundaries, without assuming a guest error location.
        batch = Batch(states[2], steps[2:3])
        claim, tape = batch.claim, batch.tape
        raw, step = steps[2]
        handles = 17+len(raw)
        old_pieces = handles+2
        raw_end = old_pieces+len(tuple(encode_increment(step.raw)))
        assert tape[handles:old_pieces] == [0, 1] and tape[raw_end:raw_end+2] == [0, 0]
        bad = [(0, tape[0]^1), (8, tape[8]^1), (16, 65536), (17, 256),
               (handles, 1), (handles+1, 2), (old_pieces, 32), (old_pieces+1, 3),
               (old_pieces+2, tape[old_pieces+2]^1), (raw_end-1, 2), (raw_end, 2),
               (raw_end+1, 33)]
        for at, value in bad:
            altered = list(tape)
            altered[at] = value
            guest(vm, work, claim.inputs(), altered)
            rejected += 1
        guest(vm, work, claim.inputs(), tape[:-1])
        rejected += 1
        # Remove a required posting, change an authenticated sibling, or route
        # at a different bit inside a genuine populated map.
        batch = Batch(states[9], steps[9:10])
        raw, step = steps[9]
        first_path, update = step.updates[0]
        assert first_path.entry and first_path.path and len(step.updates) == 2
        first = 17+len(raw)+2+len(tuple(encode_increment(step.raw)))
        edge = first+12
        assert batch.tape[edge] == first_path.path[0][0]
        for at, value in ((first, 0), (first+1, first_path.entry.key^1), (first+2, 0),
                          (edge, 32), (edge+1, batch.tape[edge+1]^1)):
            bad = batch.tape.copy()
            bad[at] = value
            guest(vm, work, batch.claim.inputs(), bad)
            rejected += 1
        last = edge+9*len(first_path.path)+len(tuple(encode_increment(update)))
        guest(vm, work, batch.claim.inputs(), batch.tape[:last])
        rejected += 1
        for bad_claim in (replace(claim, before=bytes(32)), replace(claim, end=claim.end+1)):
            guest(vm, work, bad_claim.inputs(), tape)
            rejected += 1
    original = [oracle(records[:pin])[:32] for pin in range(len(records)+1)]
    reads = 0
    for pin, root in enumerate(original):
        for key in (0, 6, 7, 255, 0xffffffff):
            for latest in (False, True):
                q = Query(key, pin//3, pin, latest)
                out = verify_query(index.state, pin, root, q, index.read(pin, q))
                expected = []
                for pos in range(q.start, q.stop):
                    row = records[pos]
                    if row and len(row) >= 1+4*row[0] and key in {
                        int.from_bytes(row[j:j+4], 'big') for j in range(1, 1+4*row[0], 4)}:
                        expected.append((pos, row))
                assert out == tuple(expected[-1:] if latest else expected)
                reads += 1
    result = dict(guest_intervals=len(intervals), rejected_guest_inputs=rejected, old_keyed_queries=reads)
    if proof_out:
        batch = Batch(states[2], steps[2:3])
        certificate = batch.prove(vm)
        proof_out.write_bytes(certificate)
        for other in (replace(batch.claim, after=bytes(32)), replace(batch.claim, start=1),
                      replace(batch.claim, before=bytes(32))):
            try:
                other.verify(vm, certificate)
            except ValueError:
                continue
            raise AssertionError('source proof accepted at different endpoints')
        result.update(proof_bytes=len(certificate), proof_sha256=sha256(certificate).hexdigest())
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('miden', type=Path)
    parser.add_argument('--proof-out', type=Path)
    args = parser.parse_args()
    print(json.dumps(check(MidenArgument(args.miden, proof_hash='poseidon2'), args.proof_out), sort_keys=True))
