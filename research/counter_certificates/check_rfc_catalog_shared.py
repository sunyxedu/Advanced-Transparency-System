"""Exercise joint queries, pinned recursive caps and detached readers at original cuts."""

import argparse
import json
import random
import subprocess
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from check_rfc_catalog_argument import frame, oracle
from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory
from rfc_catalog_archive import Archive, CertifiedRun, layout
from rfc_catalog_argument import Catalog, MidenArgument
from rfc_catalog_cap import Cap, CapProver, manifest_entry
from rfc_catalog_query import Query
from rfc_catalog_shared import (PROGRAM, PROGRAM_HASH, SharedFrontier, public_inputs, public_outputs,
                                query_execution, query_witness, verify_shared)


def rejected(call, *args):
    try:
        call(*args)
    except ValueError:
        return
    raise AssertionError('accepted an inconsistent claim')


def matches(entries, q):
    pairs = tuple((i, raw) for i, (raw, keys) in enumerate(entries)
                  if q.start <= i < q.stop and q.key in keys)
    return pairs[-1:] if q.latest else pairs


def digest_only(adapter, runs, path):
    path.write_text(json.dumps([manifest_entry(r.catalog.statement) for r in runs]))
    digest = json.loads(subprocess.check_output([adapter, 'digest', path], text=True))
    return Cap(len(runs), tuple(map(int, digest)), b'')


def check_windows(vm, adapter, work):
    rng = random.Random(713)
    keys = [0, 1, 2, 5, 7, 8, 9, (1 << 32) - 1]
    entries = [(b'\xff\xab', ()), (b'', ())]
    for i in range(31):
        labels = rng.choices(keys, k=rng.randrange(1, 6))
        entries.append((frame(labels, bytes([i ^ 37])), labels))
    checked = 0
    for n in (0, 1, 2, 3, 7, 13, 31, 33):
        raw = Directory(TreeHash, True)
        for v, _ in entries[:n]:
            raw.append_leaf(TreeHash.leaf(v))
        runs = [CertifiedRun(Catalog(v for v, _ in entries[s:s+w]), b'') for s, w in layout(n, False)]
        mid = len(runs) // 2
        caps = (digest_only(adapter, runs[:mid], work/'hi.json'),
                digest_only(adapter, runs[mid:], work/'lo.json'))
        for j in range(12):
            pin = n if j % 4 == 0 else rng.randrange(n+1)
            lo, hi = sorted((rng.randrange(pin+1), rng.randrange(pin+1))) if j % 3 else (0, pin)
            q = Query(rng.choice(keys+[17]), lo, hi, j % 2 == 1)
            public = public_inputs(pin, n, q, *caps)
            tape, records = query_witness(raw, runs, pin, q)
            assert records == matches(entries, q)
            root = oracle([v for v, _ in entries[:pin]])[:32]
            query_execution(vm, public, tape, public_outputs(root, records, q), prove=False)
            checked += 1
    return checked


def check_real(vm, adapter):
    entries = [(frame([7, 1, 7], b'first'), [7, 1]), (b'\xff\xaa', []),
               (frame([7, 9]), [7, 9]), (b'', []), (frame([3, 7]), [3, 7]),
               (frame([9]), [9]), (frame([7], b'last'), [7])]
    archive = Archive(vm)
    for v, _ in entries:
        archive.append(v)
    cap_prover = CapProver(vm, adapter)
    frontier = SharedFrontier(cap_prover, band_bits=2)
    first_caps = frontier.refresh(archive.peaks)
    assert [c.count for c in first_caps] == [1, 2]
    cases = ((5, Query(7, 0, 5)), (7, Query(7, 0, 7, True)), (3, Query(8, 0, 3)))
    sizes = []
    for pin, q in cases:
        original = oracle([v for v, _ in entries[:pin]])[:32]
        answer = frontier.answer(archive, pin, q)
        reader = MidenArgument(vm.executable)
        assert answer.high is first_caps[0] and answer.low is first_caps[1]
        assert verify_shared(reader, pin, original, q, answer) == matches(entries, q)
        sizes.append([len(answer.high.proof), len(answer.low.proof), len(answer.proof)])
        rejected(verify_shared, reader, pin, TreeHash.leaf(b'other'), q, answer)
        rejected(verify_shared, reader, pin, original, replace(q, key=0), answer)
        rejected(verify_shared, reader, pin, original, q, replace(answer, proof=answer.proof[:-1]))
        if answer.records:
            rejected(verify_shared, reader, pin, original, q, replace(answer, records=()))
        else:
            rejected(verify_shared, reader, pin, original, q,
                     replace(answer, records=((0, entries[0][0]),)))

    # Use the same cap arguments against altered descriptor, prefix-path and fence advice.
    pin, q = cases[0]
    tape, records = query_witness(archive.raw, archive.peaks, pin, q)
    public = public_inputs(pin, archive.raw.count, q, *first_caps)
    expected = public_outputs(archive.pin(pin), records, q)
    for j in (0, 10, 3*18, 3*18+8, 3*18+16, len(tape)-1):
        changed = tape.copy()
        changed[j] ^= 1
        rejected(lambda: query_execution(vm, public, changed, expected, prove=False))
    cap = first_caps[0]
    rejected(replace(cap, digest=(cap.digest[0] ^ 1, *cap.digest[1:])).verify, vm)
    rejected(cap_prover.prove, [replace(archive.peaks[0], proof=archive.peaks[-1].proof)])
    return sizes


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--vm', type=Path, required=True)
    parser.add_argument('--adapter', type=Path, required=True)
    parser.add_argument('--prove', action='store_true')
    args = parser.parse_args()
    vm = MidenArgument(args.vm, proof_hash='poseidon2')
    with TemporaryDirectory() as directory:
        work = Path(directory)
        vm.check_program()
        vm.compile_pinned(PROGRAM, PROGRAM_HASH, work/'query.mast')
        count = check_windows(vm, args.adapter, work)
    print(json.dumps(dict(guest_queries=count, proof_bytes=check_real(vm, args.adapter) if args.prove else [])))
