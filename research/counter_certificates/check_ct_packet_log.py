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
from ct_balance_log import Archive as BinaryArchive, GENESIS, verify_aggregate_profile, verify_chain_profile
from ct_packet_log import Archive,NewerPin,evidence_during_proving,read,read_during_proving
from ct_semantic_index import verified_journal
import ct_segment_log
import packet_filters


def check(a):
    images = json.loads(a.images.read_bytes())
    mapper = bytes.fromhex(images["policy"])
    assert mapper == sha256(a.wasm.read_bytes()).digest()
    a.output.mkdir(parents=True,exist_ok=True)
    settings=dict(greedy=a.greedy,block_root=a.block_root,splice=a.splice,fuse=a.fuse,priority=a.priority,chain=a.fragment_chain)
    filters=packet_filters.reference() if a.filtered else None
    def make_store():
        if a.segments:
            return ct_segment_log.Archive(a.bits,tuple(a.bases),mapper,filters=filters)
        return Archive(a.bits,tuple(a.bases),mapper,**settings,filters=filters)
    archive = make_store()
    lookup = ct_segment_log.read if a.segments else read
    binary = None
    if a.control:
        binary=ct_segment_log.Archive(1,(2,),mapper,kind="single") if a.segments else BinaryArchive(1,mapper,merkle=True)
    labels,cuts,journals,costs,receipts,sources = [],[],[],[],[],[]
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
            sources.append(source)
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
        state = verify_chain_profile(a.host,images["step"],receipts,mapper,archive.code)
        assert state == archive.state
    target = a.output/"chain.input"
    target.write_bytes(archive.code+len(journals).to_bytes(4,"little")+b"".join(journals))
    total_proof = None
    if receipts:
        receipt = a.output/"chain.receipt"
        if a.prove:
            total_proof = run("prove",a.chain,target,receipt,"succinct",*receipts)
        assert verify_aggregate_profile(a.host,images["chain"],receipt,mapper,archive.code)==state
    pins,keys = signed_pins(a.fixture,a.wasm,archive.records,labels,cuts)
    reads = 0
    for n,root in enumerate(pins):
        assert archive.raw.at(n).root==root
        for key in keys:
            for lo in {0,n//2,n}:
                for latest in (False,True):
                    e = archive.evidence(n,key,lo,n,latest)
                    got = lookup(archive.profile,state,n,root,key,lo,n,latest,e)
                    good = tuple((i,archive.records[i]) for i in range(lo,n) if key in labels[i])
                    assert got==(good[-1:] if latest else good)
                    reads += 1
    present = next(k for row in labels for k in row)
    n = state.size
    e = archive.evidence(n,present,0,n,False)
    rejected(lookup,archive.profile,state,n,bytes(32),present,0,n,False,e)
    rejected(lookup,archive.profile,state,n,pins[n],present,0,n,False,replace(e,payloads=()))
    lag_reads = suppressed = clear_rows = 0
    settled = make_store()
    with policy(a.reader,a.wasm,mapper) as reader_project:
        for block,end in enumerate(cuts):
            begin = settled.state.size
            assert settled.state.encode()==journals[block][41:209]
            for pin in range(begin+1,end+1):
                for key in keys:
                    for lo in {0,pin//2,pin}:
                        for latest in (False,True):
                            witness = evidence_during_proving(settled,archive.raw,archive.records,labels,
                                                              pin,key,lo,pin,latest)
                            got = read_during_proving(archive.profile,settled.state,pin,pins[pin],key,lo,
                                                      pin,latest,witness,reader_project,read_settled=lookup)
                            good = tuple((i,archive.records[i]) for i in range(lo,pin) if key in labels[i])
                            assert got==(good[-1:] if latest else good)
                            if type(witness) is NewerPin and witness.tail is not None:
                                clear_rows += len(witness.tail.records)
                                suppressed += int(latest and lo<begin and witness.covered is None)
                                if key==present and not lo and not latest and pin==end:
                                    def corrupt():
                                        return read_during_proving(archive.profile,settled.state,pin,pins[pin],
                                            key,lo,pin,latest,replace(witness,tail=None),reader_project,read_settled=lookup)
                                    rejected(corrupt)
                            lag_reads += 1
            _,_,replayed = settled.prepare(archive.records[begin:end],labels[begin:end],sources[block])
            assert replayed.encode()==journals[block][209:]
    assert state != GENESIS
    index=archive.directory if a.segments else archive.index
    return dict(records=n,pins=len(pins),historical_reads=reads,real_source_receipts=len(journals),
                verified_step_receipts=len(receipts),verified_aggregate=bool(receipts),
                aggregate_proof=total_proof,mapper=mapper.hex(),bits=a.bits,bases=a.bases,filtered=a.filtered,**settings,
                segments=a.segments,markers=sum(len(book.ends) for book in archive.books.values()) if a.segments else None,
                pending=n and index.state.incoming.size,actual_forks=len(index.pages),
                posted_keys=len(index.postings),reads_during_lag=lag_reads,
                earlier_latest_payloads_skipped=suppressed,tail_row_disclosures=clear_rows,blocks=costs)


if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    for name in ("host","reader","wasm","fixture","images","program","chain","output"):
        parser.add_argument(name,type=Path)
    parser.add_argument("--block",nargs=2,action="append",required=True)
    parser.add_argument("--bits",type=int,default=8)
    parser.add_argument("--bases",type=int,nargs="+",default=[2,2])
    parser.add_argument("--control",action="store_true")
    parser.add_argument("--greedy",action="store_true")
    parser.add_argument("--block-root",action="store_true",help="send the final partial source block directly to the root")
    parser.add_argument("--splice",action="store_true",help="coalesce private carries of each incoming sorted fragment")
    parser.add_argument("--fuse",action="store_true",help="reuse rows already present in a directly forwarded packet")
    parser.add_argument("--filtered",action="store_true",help="certify negative summaries of pending packets")
    parser.add_argument("--priority",action="store_true",help="verify the largest complete-count schedule on a shared sparse cut")
    parser.add_argument("--fragment-chain",action="store_true",help="commit once per arriving sorted fragment")
    parser.add_argument("--segments",action="store_true",help="route a single counted posting segment per key in this block")
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument("--prove",action="store_true")
    mode.add_argument("--existing",action="store_true")
    args=parser.parse_args()
    results=check(args)
    report = "recheck.json" if args.existing else "results.json"
    (args.output/report).write_text(json.dumps(results,indent=2)+"\n")
    print(json.dumps(results))
