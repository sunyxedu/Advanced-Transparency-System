"""Run the pinned guest and verify a detached STARK against Python SHA-256."""

import argparse
import json
import random
import struct
import subprocess
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from rfc_catalog_argument import Catalog, MidenArgument, PROGRAM, Row, ordered_handles


def frame(keys, payload=b''):
    return bytes([len(keys)]) + b''.join(struct.pack('>I', k) for k in keys) + payload


def oracle(records):
    def tree(leaves, tag, empty):
        if not leaves:
            return sha256(empty).digest()
        if len(leaves) == 1:
            return leaves[0]
        m = 1 << ((len(leaves) - 1).bit_length() - 1)
        return sha256(tag + tree(leaves[:m], tag, empty) + tree(leaves[m:], tag, empty)).digest()

    raw = [sha256(b'\0' + v).digest() for v in records]
    rows = []
    for i, v in enumerate(records):
        if v and 4 * v[0] + 1 <= len(v):
            keys = {int.from_bytes(v[j:j+4], 'big') for j in range(1, 1+4*v[0], 4)}
            rows.extend((k, i) for k in keys)
    labels = [sha256(b'\2' + struct.pack('>II', k, i) + raw[i]).digest()
              for k, i in sorted(rows)]
    return tree(raw, b'\1', b'') + tree(labels, b'\3', b'\4')


def run_guest(vm, directory, claim, advice, *, accepted):
    inputs = directory / 'guest.inputs'
    outputs = directory / 'guest.outputs'
    inputs.write_text(json.dumps({**claim.inputs(), 'advice_stack': advice}))
    run = subprocess.run([vm.executable, 'run', PROGRAM, '-i', inputs, '-o', outputs],
                         capture_output=True, text=True)
    if accepted:
        if run.returncode:
            raise AssertionError(run.stderr)
        assert json.loads(outputs.read_text()) == claim.outputs()
    else:
        assert run.returncode and 'Failed to execute program' in run.stderr, run.stderr


def check(vm, proof_out=None):
    vm.check_program()
    rng = random.Random(37191)
    for count in (0, 1, 255, 256, 257, 1400):
        keys = [rng.randrange(2**32) for _ in range(31)] + [0, 2**32-1, 0x01020304]
        rows = [Row(rng.choice(keys), i, bytes(32)) for i in range(count)]
        assert ordered_handles(rows) == sorted(range(count), key=lambda i: (rows[i].key, i))
    cases = [(), (b'',), (b'\0',), (b'\xffshort', frame([2**32-1, 0, 0])),
             (frame([7, 7], b'a'), frame([2, 0x09040005], b'b'), b'\xffabc')]
    for width in (1, 2, 3, 4, 53, 54, 55, 56, 62, 63, 64, 65, 118, 119, 127, 130, 257):
        cases.append((b'\0' + rng.randbytes(width - 1),))
    cases.append(tuple(frame([i % 3, (13 * i) % 7, i % 3], rng.randbytes(i)) for i in range(9)))
    with TemporaryDirectory() as work:
        work = Path(work)
        for records in cases:
            catalog = Catalog(records)
            claim = catalog.statement
            assert claim.raw_root + claim.catalog_root == oracle(records)
            run_guest(vm, work, claim, catalog.advice(), accepted=True)
        catalog = Catalog(cases[4])
        claim, advice = catalog.statement, catalog.advice()
        header = advice[:-len(catalog.handles)]
        assert catalog.handles == [2, 0, 1, 3]
        for bad in ([0, 1, 2, 3], [2, 0, 0, 3], [2, 1, 0, 3], [2, 0, 1, 4], [2, 0, 1]):
            run_guest(vm, work, claim, header + list(map(str, bad)), accepted=False)
        run_guest(vm, work, replace(claim, rows=2), advice, accepted=False)
        for offset, value in ((0, 65536), (1, 256), (1, 2**32)):
            bad = list(advice)
            bad[offset] = str(value)
            run_guest(vm, work, claim, bad, accepted=False)
    proof = vm.prove(catalog)
    if proof_out:
        proof_out.write_bytes(proof)
    for bad in (replace(claim, size=4), replace(claim, rows=1),
                replace(claim, raw_root=bytes(32)), replace(claim, catalog_root=bytes(32))):
        try:
            vm.verify(bad, proof)
        except ValueError:
            continue
        raise AssertionError('proof accepted under altered public statement')
    try:
        vm.verify(claim, proof[:len(proof)//2])
    except ValueError:
        pass
    else:
        raise AssertionError('accepted truncated proof')
    return {'guest_executions': len(cases), 'bad_witnesses_rejected': 9,
            'bad_certificate_inputs_rejected': 5, 'proof_bytes': len(proof),
            'proof_sha256': sha256(proof).hexdigest()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('miden', type=Path, help='trusted miden-vm 0.36.4 executable')
    parser.add_argument('--proof-out', type=Path)
    args = parser.parse_args()
    print(json.dumps(check(MidenArgument(args.miden), args.proof_out), sort_keys=True))
