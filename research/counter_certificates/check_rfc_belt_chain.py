"""Verify an acyclic three-layer state argument and historical answers from only public receipts."""

import argparse
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from check_rfc_catalog_argument import frame, oracle
from rfc_belt_argument import Batch, Interval
from rfc_belt_chain import ChainProver, PROGRAMS, Receipt, descriptor, verify_history
from rfc_belt_index import BeltIndex, GENESIS
from rfc_catalog_argument import MidenArgument
from rfc_catalog_query import Query


def rejected(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError('accepted inconsistent evidence')


def check(vm, adapter, work):
    prover = ChainProver(vm, adapter)
    records = [frame([7, 7], b'A'), b'\xff\x00', frame([0], b'B'), frame([7], b'C')]
    labels = [{7}, set(), {0}, {7}]
    index, states, steps = BeltIndex(), [GENESIS], []
    for raw in records:
        steps.append((raw, index.append(raw)))
        states.append(index.state)
    proofs = {}

    def receipt(name, level, claim, create):
        path = work/(name+'.proof')
        if path.exists():
            item = Receipt(level, claim, path.read_bytes())
        else:
            item = create()
            assert item.level == level and item.claim == claim
        item.verify(vm)
        if not path.exists():
            path.write_bytes(item.proof)
        proofs[name] = dict(level=level, size=len(item.proof), hash=sha256(item.proof).hexdigest())
        return item

    def local(name, start, end):
        batch = Batch(states[start], steps[start:end])
        return receipt(name, 0, batch.claim, lambda: Receipt(0, batch.claim, batch.prove(vm)))

    def compose(name, depth, parts, transcript):
        a, b = parts[0].claim, parts[-1].claim
        claim = Interval(a.start, b.end, a.before, b.after)
        return receipt(name, depth, claim, lambda: prover.prove(depth, parts, proof_hash=transcript))

    first, second, third = local('first', 0, 1), local('second', 1, 3), local('third', 3, 4)
    left = compose('left', 1, (first, second), 'poseidon2')
    right = compose('right', 1, (third,), 'poseidon2')
    top = compose('top', 2, (left, right), 'blake3-256')
    # Verify all cuts at the moment of stopping, including the middle of a batch.
    early = local('stopped-at-two', 1, 2)
    covers = ((), (first,), (first, early), (left,), (top,))
    growing = BeltIndex()
    for size, cover in enumerate(covers):
        if size:
            growing.append(records[size-1])
        q = Query(7, 0, size, True)
        expected = tuple((p, records[p]) for p in range(size) if 7 in labels[p])[-1:]
        assert verify_history(vm, cover, growing.state, size, oracle(records[:size])[:32], q, growing.read(size, q)) == expected
    checks = 0
    for pin in range(5):
        original = oracle(records[:pin])[:32]
        for key in (0, 7, 17):
            for latest in (False, True):
                for start in {0, pin//2}:
                    q = Query(key, start, pin, latest)
                    expected = tuple((j, records[j]) for j in range(start, pin) if key in labels[j])
                    assert verify_history(vm, (top,), index.state, pin, original, q, index.read(pin, q)) == (
                        expected[-1:] if latest else expected)
                    checks += 1
    pin, q = 3, Query(7, 0, 3)
    root, evidence = oracle(records[:pin])[:32], index.read(pin, q)
    answer = ((0, records[0]),)
    for cover in ((left, right), (first, second, third), (first, second, right)):
        assert verify_history(vm, cover, index.state, pin, root, q, evidence) == answer
    bad_covers = [(right,), (right, left), (first, third), (replace(top, level=1),),
                  (replace(top, proof=top.proof[:-11]),), (replace(top, claim=replace(top.claim, after=bytes(32))),),
                  (replace(top, level=4),)]
    for bad in bad_covers:
        rejected(verify_history, vm, bad, index.state, pin, root, q, evidence)
    rejected(verify_history, vm, (top,), replace(index.state, mapping=bytes(32)), pin, root, q, evidence)
    rejected(verify_history, vm, (top,), index.state, pin, bytes(32), q, evidence)
    rejected(verify_history, vm, (top,), index.state, pin, root, q,
             replace(evidence, opening=replace(evidence.opening, records=(b'other',))))
    rejected(verify_history, vm, (top,), index.state, pin, root, q, replace(evidence, posting=None))
    # Send complete, genuine proof objects to the VM without using the host's
    # adjacency precheck. The parent itself must enforce the program and links.
    with TemporaryDirectory() as tmp:
        scratch = Path(tmp)
        mast = prover.compile(1, scratch)
        actual = [(first, 'first'), (second, 'second'), (third, 'third')]
        def run(parts, public, child_program):
            children = [dict(claim=descriptor(r.claim), proof=str((work/(name+'.proof')).resolve())) for r, name in parts]
            manifest = scratch/'case.json'
            manifest.write_text(json.dumps(dict(claim=descriptor(public), child_program=child_program, children=children)))
            return subprocess.run([prover.adapter, 'chain-run', manifest, mast], capture_output=True, text=True)
        result = run(actual[:2], left.claim, PROGRAMS[0])
        assert result.returncode == 0, result.stderr
        cases = [(actual[::2], top.claim, PROGRAMS[0]), (actual[:2][::-1], left.claim, PROGRAMS[0]),
                 (actual[:2], top.claim, PROGRAMS[0]), ([(left, 'left')], left.claim, PROGRAMS[1]),
                 (actual[:2], replace(left.claim, before=bytes(32)), PROGRAMS[0]),
                 (actual[:2], replace(left.claim, after=bytes(32)), PROGRAMS[0])]
        for parts, public, child_program in cases:
            assert run(parts, public, child_program).returncode != 0
    return dict(proofs=proofs, original_stops=len(covers), historical_reads=checks+3,
                rejected_cold_packets=len(bad_covers)+4, rejected_parent_inputs=len(cases))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('miden', type=Path)
    parser.add_argument('adapter', type=Path)
    parser.add_argument('--artifacts', type=Path, help='retain and independently reverify proofs at this directory')
    args = parser.parse_args()
    with TemporaryDirectory() as scratch:
        directory = args.artifacts or Path(scratch)
        directory.mkdir(parents=True, exist_ok=True)
        print(json.dumps(check(MidenArgument(args.miden, proof_hash='poseidon2'), args.adapter, directory), sort_keys=True))
