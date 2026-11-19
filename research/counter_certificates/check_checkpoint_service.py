"""Prove both complete services from genesis and read old raw records at operator-authenticated pins."""

import argparse
from base64 import b64decode
from dataclasses import replace
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import pack
import subprocess
import sys
from time import perf_counter

from check_ct_certified_service import policy
from check_vindex_history import rejected
import checkpoint_service as service
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path, verify_consistency


def prove(host, program, image, path, proof, expected, assumptions):
    report = proof.with_suffix(".proof.json")
    stats = {}
    if proof.exists():
        if report.exists():
            stats = json.loads(report.read_bytes())
            assert stats["sha256"] == sha256(proof.read_bytes()).hexdigest()
    else:
        temp = proof.with_suffix(".partial-receipt")
        started = perf_counter()
        proc = subprocess.run([host,"prove",program,path,temp,"succinct",*assumptions],
                              check=True,capture_output=True,text=True)
        stats = dict(seconds=perf_counter()-started, prover=proc.stdout.strip())
        assert verified_journal(host,image,temp) == expected
        temp.replace(proof)
    assert verified_journal(host,image,proof) == expected
    stats.update(receipt_bytes=proof.stat().st_size,sha256=sha256(proof.read_bytes()).hexdigest())
    report.write_text(json.dumps(stats,indent=2)+"\n")
    return stats


def check(a):
    corpus = a.corpus.read_bytes()
    verify = [sys.executable,a.verifier] if a.ct else [a.verifier]
    subprocess.run([*verify,"verify-prefix",*(["--log",a.ct_log] if a.ct else [])],
                   input=corpus,check=True,capture_output=True)
    corpus_hash = sha256(corpus).hexdigest()
    all_raw = [b64decode(v,validate=True) for v in json.loads(corpus)["Texts"]]
    original = Directory(TreeHash,True)
    for row in all_raw:
        original.append_leaf(TreeHash.leaf(row))
    ids = json.loads((a.images/"images.json").read_bytes())
    mapper = sha256(a.wasm.read_bytes()).digest()
    assert ids["policy"] == mapper.hex()
    a.output.mkdir(parents=True,exist_ok=True)
    archives = {m: service.Archive(m,mapper,Random(0x4e504c47)) for m in a.modes}
    receipts, statements, results = ({m:[] for m in archives},{m:[] for m in archives},{m:{} for m in archives})
    start, blocks = 0, []
    with policy(a.reader,a.wasm,mapper) as project:
        for block in a.blocks:
            info = json.loads((block/"source.json").read_bytes())
            assert info["corpus_hash"] == corpus_hash and info["base"] == start and info["source_image"] == ids["source"]
            end = start+info["count"]
            receipt = block/"source.receipt"
            source = verified_journal(a.host,ids["source"],receipt)
            assert source == (block/"source.expected").read_bytes() and info["root_at_end"] == original.at(end).root.hex()
            blocks.append((start,end,source,receipt))
            start = end
        raw = all_raw[:start]
        labels = project(raw)
    keys = sorted({k for names in labels for k in names})
    missing = b"checkpoint-verified.absent."
    assert missing not in keys
    keys.append(missing)
    checks = {m:0 for m in archives}
    with policy(a.reader,a.wasm,mapper) as cold_project:
        @lru_cache(maxsize=128)
        def projected(rows):
            return cold_project(rows)
        for number,(begin,end,source,receipt) in enumerate(blocks):
            for mode in (list(archives) if number%2 == 0 else reversed(archives)):
                archive = archives[mode]
                for pin in range(begin+1,end+1):
                    for k in keys:
                        for lo,hi in {(0,pin),(pin//2,pin),(0,begin),(pin,pin)}:
                            expected = tuple((i,raw[i]) for i in range(lo,hi) if k in labels[i])
                            for latest in (False,True):
                                opening = service.while_proving(archive,original,raw,labels,pin,k,lo,hi,latest)
                                got = service.read_available(archive.p,mode,archive.state,pin,original.at(pin).root,
                                                             k,lo,hi,latest,opening,projected)
                                assert got == (expected[-1:] if latest else expected)
                                checks[mode] += 1
                tape, statement = archive.prepare(raw[begin:end],labels[begin:end],source)
                path, journal = a.output/f"{mode}-{number}.input", a.output/f"{mode}-{number}.journal"
                path.write_bytes(tape)
                proc = subprocess.run([a.host,"execute",a.images/"checkpoint_step.bin",path,journal,receipt],
                                      check=True,capture_output=True,text=True)
                assert journal.read_bytes() == statement
                proof = a.output/f"{mode}-{number}.receipt"
                stats = prove(a.host,a.images/"checkpoint_step.bin",ids["step"],path,proof,statement,[receipt])
                entry = dict(witness_bytes=len(tape), execution=proc.stdout.strip(), **stats)
                results[mode].setdefault("blocks",[]).append(entry)
                print("step",mode,number,json.dumps(entry),flush=True)
                receipts[mode].append(proof)
                statements[mode].append(statement)
    for mode, archive in archives.items():
        state = service.verified_steps(a.host,ids["step"],receipts[mode],mapper,mode)
        assert state == archive.state
        path = a.output/f"{mode}-chain.input"
        path.write_bytes(bytes([mode])+pack("<I",len(blocks))+b"".join(statements[mode]))
        proof = a.output/f"{mode}-chain.receipt"
        agg = b"CPROOT01"+mapper+bytes([mode])+state.encode()
        results[mode]["chain"] = prove(a.host,a.images/"checkpoint_chain.bin",ids["chain"],path,proof,agg,receipts[mode])
        trusted = service.verified_aggregate(a.host,ids["chain"],proof,mapper,mode)
        assert trusted == state
        reads = hits = positions = extensions = 0
        for pin in range(len(raw)+1):
            r = original.at(pin).root
            verify_consistency(pin,len(all_raw),r,original.root(),consistency_path(original.at(len(all_raw)),pin))
            for i in range(pin):
                record, path = archive.position(pin,i)
                assert service.read_position(pin,r,i,record,path) == raw[i]
                positions += 1
            for earlier in range(pin+1):
                verify_consistency(earlier,pin,original.at(earlier).root,r,archive.extension(earlier,pin))
                extensions += 1
            for key in keys:
                for lo in range(pin+1):
                    for hi in range(lo,pin+1):
                        rows = tuple((i,raw[i]) for i in range(lo,hi) if key in labels[i])
                        for latest in (False,True):
                            e = archive.evidence(pin,key,lo,hi,latest)
                            got = service.read(archive.p,mode,trusted,pin,r,key,lo,hi,latest,e)
                            assert got == (rows[-1:] if latest else rows)
                            reads += 1
                            hits += bool(got)
        key = next(k for names in labels for k in names)
        n = state.size
        e = archive.evidence(n,key,0,n,False)
        rejected(service.read,archive.p,mode,trusted,n,bytes(32),key,0,n,False,e)
        rejected(service.read,archive.p,mode,trusted,n,state.raw,key,0,n,False,replace(e,payloads=()))
        results[mode].update(reads=reads, positive_reads=hits, reads_while_proving=checks[mode],
                             original_position_reads=positions, original_extensions=extensions, directory=trusted.mapping.hex())
    report = dict(corpus=corpus_hash, total_public_records=len(all_raw), public_root=original.root().hex(),
                  records=len(raw), pins=len(raw)+1, keys=len(keys)-1, images=ids,source_blocks=len(blocks),
                  results=results)
    (a.output/"service.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({m:{k:v for k,v in res.items() if k.startswith("reads")} for m,res in results.items()}))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for name in ("verifier","corpus","reader","wasm","host","images","output"):
        p.add_argument(name,type=Path)
    p.add_argument("blocks",nargs="+",type=Path)
    p.add_argument("--ct",action="store_true")
    p.add_argument("--ct-log",choices=("argon","sabre"),default="argon")
    p.add_argument("--modes",nargs="+",type=int,choices=range(1,7),default=(1,2))
    check(p.parse_args())
