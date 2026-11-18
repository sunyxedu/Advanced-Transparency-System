"""Check independent source receipts, original signed pins and detached balance lookups."""

import argparse
from base64 import b64encode
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from functools import partial
import re
import subprocess
from tempfile import TemporaryDirectory

from check_ct_certified_service import policy
from check_vindex_ct_signed import call, without_witness
from check_vindex_history import rejected
from ct_balance_log import Archive, GENESIS, read, verify_aggregate, verify_chain
from ct_semantic_epoch import Archive as VIndexArchive
from ct_semantic_index import verified_journal


def raw_block(path):
    stream = BytesIO(path.read_bytes())
    def word():
        data = stream.read(4)
        assert len(data) == 4
        return int.from_bytes(data, "little")
    records = []
    for _ in range(word()):
        size = word()
        raw = stream.read(size)
        assert len(raw) == size
        records.append(raw)
    assert not stream.read(1)
    return records


def signed_pins(fixture, wasm, records, names, cuts, *, include_issuer=False):
    keys = sorted({k.decode() for row in names for k in row} | {"audit.absent."})
    bundle = call(fixture, "produce", wasm, {"Records": [b64encode(r).decode() for r in records],
                                             "Cuts": cuts, "Keys": keys})
    assert [[k.encode() for k in row or ()] for row in bundle["Mapped"]] == [list(row) for row in names]
    trust = deepcopy(bundle["Trust"])
    del trust["Output"]["WitnessKey"]
    packet = bundle["Packet"]
    packet["Lookups"] = {k: without_witness(v) for k, v in packet["Lookups"].items()}
    with TemporaryDirectory() as scratch:
        config = Path(scratch)/"trusted-primary"
        config.write_text(json.dumps(trust))
        checked = call(fixture, "primary-lookup", config, packet)
    assert len(checked["Pins"]) == len(records)+1
    roots = [bytes.fromhex(value) for value in checked["Pins"]]
    keys = [k.encode() for k in keys]
    if include_issuer:
        public = json.dumps(trust["Input"],sort_keys=True,separators=(",",":")).encode()
        return roots,keys,sha256(public).digest()
    return roots,keys


def exercise(args):
    pins = json.loads(args.images.read_bytes())
    mapper = bytes.fromhex(pins["policy"])
    assert mapper == sha256(args.wasm.read_bytes()).digest()
    archive = Archive(args.bits, mapper, compact=args.compact,swept=args.swept,replay=args.hash_replay,merkle=args.single_merkle)
    cold_read = partial(read,compact=args.compact,swept=args.swept,replay=args.hash_replay,merkle=args.single_merkle)
    args.output.mkdir(exist_ok=True, parents=True)
    reference = VIndexArchive(mapper) if args.reference_step else None
    costs = []
    names, cuts, steps = [], [], []
    with policy(args.reader, args.wasm, mapper) as project:
        for i, (raw_path, proof_path) in enumerate(args.block):
            records = raw_block(Path(raw_path))
            keys = project(records)
            source = verified_journal(args.host, pins["source"], Path(proof_path))
            tape, before, after = archive.prepare(records, keys, source)
            names.extend(keys)
            cuts.append(after.size)
            expected = b"BRSTEP01"+mapper+archive.code+before.encode()+after.encode()
            target = args.output / f"step-{i}.input"
            target.write_bytes(tape)
            journal = args.output / f"step-{i}.journal"
            run = subprocess.run([args.host, "execute", args.program, target, journal, proof_path],
                                 check=True, capture_output=True,text=True)
            assert journal.read_bytes() == expected
            steps.append(expected)
            if reference is not None:
                ref_tape, old, new, _ = reference.prepare(records,keys,source)
                ref_input = args.output/f"reference-{i}.input"
                ref_output = args.output/f"reference-{i}.journal"
                ref_input.write_bytes(ref_tape)
                ref = subprocess.run([args.host,"execute",args.reference_step,ref_input,ref_output,proof_path],
                                     check=True,capture_output=True,text=True)
                assert ref_output.read_bytes() == b"CTSTEP02"+mapper+old.encode()+new.encode()
                assert new.raw == archive.raw.root() and old.size == before.size and new.size == after.size
                def cycles(result):
                    return int(re.search(r"user_cycles=(\d+)",result.stdout).group(1))
                costs.append(dict(records=len(records),proposed_cycles=cycles(run),reference_cycles=cycles(ref),
                                  proposed_witness_bytes=len(tape),reference_witness_bytes=len(ref_tape)))
    (args.output/"chain.input").write_bytes(archive.code+len(steps).to_bytes(4,"little")+b"".join(steps))
    (args.output/"chain.expected").write_bytes(b"BRROOT01"+mapper+archive.code+archive.state.encode())
    state = archive.state
    if args.receipt:
        assert len(args.receipt) == len(steps)
        state = verify_chain(args.host, pins["step"], args.receipt, mapper, args.bits,args.compact,args.swept,args.hash_replay,args.single_merkle)
        assert state == archive.state
        rejected(verify_chain, args.host, pins["step"], args.receipt, mapper, args.bits % 8 + 1)
        rejected(verify_chain, args.host, pins["step"], args.receipt, mapper, args.bits,not args.compact)
    if args.aggregate:
        state = verify_aggregate(args.host, pins["chain"], args.aggregate, mapper, args.bits,args.compact,args.swept,args.hash_replay,args.single_merkle)
        assert state == archive.state
        rejected(verify_aggregate, args.host, pins["chain"], args.aggregate, bytes(32), args.bits)
    roots, keys = signed_pins(args.fixture, args.wasm, archive.records, names, cuts)
    queries = 0
    for cut, root in enumerate(roots):
        assert archive.raw.at(cut).root == root
        for key in keys:
            for low in {0, cut//2, cut}:
                for latest in (False, True):
                    payload = archive.evidence(cut, key, low, cut, latest)
                    result = cold_read(state, args.bits, cut, root, key, low, cut, latest, payload)
                    correct = tuple((p,archive.records[p]) for p in range(low,cut) if key in names[p])
                    assert result == (correct[-1:] if latest else correct)
                    queries += 1
    present = next((key for row in names for key in row), None)
    if present is not None:
        cut = state.size
        proof = archive.evidence(cut,present,0,cut,False)
        rejected(cold_read,state,args.bits,cut,roots[cut],present,0,cut,False,replace(proof,tables=()))
        rejected(cold_read,state,args.bits,cut,bytes(32),present,0,cut,False,proof)
        rejected(cold_read,state,args.bits,cut,roots[cut],present,0,cut,False,
                 replace(proof,payload=replace(proof.payload,records=())))
    assert state != GENESIS
    result = dict(records=state.size, signed_pins=len(roots), queries=queries, groups=len(archive.postings),
                  verified_source_blocks=len(steps), verified_step_receipts=len(args.receipt),
                  verified_aggregate=bool(args.aggregate), radix_bits=args.bits, compact=args.compact,
                  swept=args.swept,hash_replay=args.hash_replay,single_merkle=args.single_merkle)
    if reference is not None:
        result["same_blocks_vindex_comparison"] = costs
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for field in ("host","reader","wasm","fixture","images","program","output"):
        p.add_argument(field,type=Path)
    p.add_argument("--block",nargs=2,action="append",required=True,metavar=("SOURCE_INPUT","SOURCE_RECEIPT"))
    p.add_argument("--bits",type=int,default=8)
    modes = p.add_mutually_exclusive_group()
    modes.add_argument("--compact",action="store_true")
    modes.add_argument("--swept",action="store_true")
    modes.add_argument("--hash-replay",action="store_true")
    modes.add_argument("--single-merkle",action="store_true")
    p.add_argument("--receipt",type=Path,action="append",default=[])
    p.add_argument("--aggregate",type=Path)
    p.add_argument("--reference-step",type=Path)
    print(json.dumps(exercise(p.parse_args()),sort_keys=True))
