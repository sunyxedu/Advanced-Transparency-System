"""Check the full raw-to-packet source relation and detached original-root reads with the actual guest."""

import argparse
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from check_ct_balance_log import raw_block, signed_pins
from check_ct_certified_service import policy
from check_vindex_history import rejected
from ct_balance_log import Archive as BinaryArchive, GENESIS, verify_aggregate, verify_chain
from ct_packet_log import Archive,read
from ct_semantic_index import verified_journal


def check(a):
    images = json.loads(a.images.read_bytes())
    mapper = bytes.fromhex(images["policy"])
    assert mapper == sha256(a.wasm.read_bytes()).digest()
    a.output.mkdir(parents=True,exist_ok=True)
    archive = Archive(a.bits,tuple(a.bases),mapper)
    binary = BinaryArchive(1,mapper,merkle=True) if a.control else None
    labels,cuts,journals,costs,receipts = [],[],[],[],[]
    def run(*cmd,valid=True):
        proc = subprocess.run([a.host,*cmd],text=True,capture_output=True)
        if valid and proc.returncode:
            raise RuntimeError(proc.stderr)
        if not valid:
            assert proc.returncode!=0,"accepted an invalid packet transition"
        return proc.stdout.strip()
    with policy(a.reader,a.wasm,mapper) as project:
        for i,(raw_path,source_receipt) in enumerate(a.block):
            records = raw_block(Path(raw_path))
            names = project(records)
            labels.extend(names)
            source = verified_journal(a.host,images["source"],Path(source_receipt))
            tape,before,after = archive.prepare(records,names,source)
            cuts.append(after.size)
            path = a.output/f"step-{i}.input"
            journal = a.output/f"step-{i}.journal"
            path.write_bytes(tape)
            statement = b"BRSTEP01"+mapper+archive.code+before.encode()+after.encode()
            journals.append(statement)
            result = run("execute",a.program,path,journal,source_receipt)
            assert journal.read_bytes()==statement
            entry = dict(records=len(records),incidences=sum(len(set(k)) for k in names),
                         packet_witness_bytes=len(tape),packet_execution=result)
            damaged = bytearray(tape)
            damaged[9+(40 if before.size else 8)] ^= 1
            bad = a.output/f"invalid-{i}.input"
            bad.write_bytes(damaged)
            run("execute",a.program,bad,a.output/f"invalid-{i}.journal",source_receipt,valid=False)
            if binary is not None:
                witness,b0,b1 = binary.prepare(records,names,source)
                old_path = a.output/f"binary-{i}.input"
                old_path.write_bytes(witness)
                old_journal = a.output/f"binary-{i}.journal"
                entry["binary_execution"] = run("execute",a.program,old_path,old_journal,source_receipt)
                entry["binary_witness_bytes"] = len(witness)
                assert old_journal.read_bytes()==b"BRSTEP01"+mapper+binary.code+b0.encode()+b1.encode()
            if a.prove or a.existing:
                receipt = a.output/f"step-{i}.receipt"
                if a.prove:
                    entry["packet_proof"] = run("prove",a.program,path,receipt,"succinct",source_receipt)
                assert verified_journal(a.host,images["step"],receipt)==statement
                receipts.append(receipt)
            costs.append(entry)
    state = archive.state
    if receipts:
        state = verify_chain(a.host,images["step"],receipts,mapper,a.bits,packet=True)
        assert state == archive.state
    target = a.output/"chain.input"
    target.write_bytes(archive.code+len(journals).to_bytes(4,"little")+b"".join(journals))
    total_proof = None
    if receipts:
        receipt = a.output/"chain.receipt"
        if a.prove:
            total_proof = run("prove",a.chain,target,receipt,"succinct",*receipts)
        assert verify_aggregate(a.host,images["chain"],receipt,mapper,a.bits,packet=True)==state
    pins,keys = signed_pins(a.fixture,a.wasm,archive.records,labels,cuts)
    reads = 0
    for n,root in enumerate(pins):
        assert archive.raw.at(n).root==root
        for key in keys:
            for lo in {0,n//2,n}:
                for latest in (False,True):
                    e = archive.evidence(n,key,lo,n,latest)
                    got = read(archive.profile,state,n,root,key,lo,n,latest,e)
                    good = tuple((i,archive.records[i]) for i in range(lo,n) if key in labels[i])
                    assert got==(good[-1:] if latest else good)
                    reads += 1
    present = next(k for row in labels for k in row)
    n = state.size
    e = archive.evidence(n,present,0,n,False)
    rejected(read,archive.profile,state,n,bytes(32),present,0,n,False,e)
    rejected(read,archive.profile,state,n,pins[n],present,0,n,False,replace(e,payloads=()))
    assert state != GENESIS
    return dict(records=n,pins=len(pins),historical_reads=reads,real_source_receipts=len(journals),
                verified_step_receipts=len(receipts),verified_aggregate=bool(receipts),
                aggregate_proof=total_proof,mapper=mapper.hex(),bits=a.bits,bases=a.bases,
                pending=n and archive.index.state.incoming.size,actual_forks=len(archive.index.pages),
                posted_keys=len(archive.index.postings),blocks=costs)


if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    for name in ("host","reader","wasm","fixture","images","program","chain","output"):
        parser.add_argument(name,type=Path)
    parser.add_argument("--block",nargs=2,action="append",required=True)
    parser.add_argument("--bits",type=int,default=8)
    parser.add_argument("--bases",type=int,nargs="+",default=[2,2])
    parser.add_argument("--control",action="store_true")
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument("--prove",action="store_true")
    mode.add_argument("--existing",action="store_true")
    args=parser.parse_args()
    results=check(args)
    (args.output/"results.json").write_text(json.dumps(results,indent=2)+"\n")
    print(json.dumps(results))
