"""Build a horizon-oblivious raw hash archive directly from frames and check all old point-work maxima."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from time import process_time

from causal_raw_levels import Publisher, Server, count_at
from check_raw_rfc_lifetime_service import AREA as RAW_AREA, checked_context
from check_shared_window_genesis import config
from check_version_page_service import load
from check_vindex_lifetime_cache import AREA, NAMES, RAW
from ct_cold_disclosure import TreeHash
import external_prefix_caps as cbor
from packed_digit_runs import require
from raw_rfc_lifetimes import RawPlan
from raw_rfc_query_prices import Prices
from rfc_catalog_query import consistency_path, inclusion_path, verify_consistency, verify_inclusion


def run(case):
    path=AREA/case/"whole"
    src=RAW/case
    _,dates,rows,raw,_,signed,_=load(case)
    wire=(RAW_AREA/case/"original-calendar.cbor").read_bytes()
    _,calendar,pins,_,_=cbor.decode(wire)
    origin="go" if case.startswith("go") else case
    *_,note=config("go" if origin=="go" else "sabre")
    require(calendar==dates and checked_context(origin,wire,note)[0]==signed,"wrong external source scope")
    checkpoints=set(dates)
    selected={dates[0],dates[len(dates)//2],dates[-1]}
    at=0
    partial=0
    with TemporaryDirectory(dir=path) as d:
        levels=Path(d)/"staged"
        publisher=Publisher(levels)
        begin=process_time()
        try:
            with (src/"raw.frames").open("rb") as stream:
                while prefix:=stream.read(4):
                    require(len(prefix)==4,"short literal frame length")
                    n=int.from_bytes(prefix,"big")
                    body=stream.read(n)
                    require(len(body)==n,"truncated raw frame")
                    publisher.append(body)
                    if publisher.n in checkpoints:
                        require(publisher.checkpoint()==pins[at],"streamed history does not reach the signed original scope")
                        if publisher.n in selected:
                            early=Server(levels,src,dates[:at+1],pins[:at+1])
                            try:
                                cut=early.cut(at)
                                for p in {0,publisher.n//2,publisher.n-1}:
                                    require(inclusion_path(cut,p)==inclusion_path(raw.at(publisher.n),p),
                                            "live source cutoff requires future files")
                                    partial+=1
                            finally:early.close()
                        at+=1
        finally:publisher.close()
        build_cpu=process_time()-begin
        require(publisher.n==dates[-1] and at==len(dates),"different raw stream extent")
        physical=sum(f.stat().st_size for f in levels.iterdir())
        n=publisher.n
        require(physical==32*publisher.kept==32*sum(count_at(n,h) for h in range(n.bit_length())),
                "the physical file lengths differ from the causal counting formula")
        target=path/"causal-raw-heights"
        if target.exists():
            require({f.name for f in target.iterdir()}=={f.name for f in levels.iterdir()} and
                    all(f.read_bytes()==(target/f.name).read_bytes() for f in levels.iterdir()),"different previous raw replay")
        else:
            os.rename(levels,target)
    plan=RawPlan(rows,dates)
    kept=set()
    for i in range(plan.perfect_count):
        a,w=plan._first[i],plan.span_size(i)
        if w>=(a+w+1).bit_length():kept.add(plan.canon[i])
    out={}
    producer=Server(target,src,dates,pins)
    try:
        for mode in ("hashes","sha_blocks","extra_raw_bytes"):
            calculator=Prices(plan,kept,rows,mode)
            highest=[0,0]
            proof_identity=sha256()
            for e,t in enumerate(dates):
                cut=producer.cut(e)
                for j,(predicted,index) in enumerate((calculator.inclusion_worst(e),calculator.consistency_worst(e))):
                    producer.reset()
                    if j==0:
                        proof=inclusion_path(cut,index)
                        require(proof==inclusion_path(raw.at(t),index),"different original inclusion fields")
                        verify_inclusion(t,index,TreeHash.leaf(rows[index]),pins[e],proof)
                    else:
                        proof=consistency_path(cut,index)
                        require(proof==consistency_path(raw.at(t),index),"different original consistency fields")
                        verify_consistency(index,t,raw.at(index).root,pins[e],proof)
                    paid=(producer.work["hashes"] if mode=="hashes" else producer.work["blocks"] if mode=="sha_blocks"
                          else producer.work["extra_raw_bytes"])
                    require(predicted==paid,"native worst-case witness did not attain its metered cost")
                    highest[j]=max(highest[j],paid)
                    proof_identity.update(cbor.encode([t,index,j,proof]))
            out[mode]=dict(all_inclusion_max=highest[0],all_consistency_max=highest[1],witness_hash=proof_identity.hexdigest())
    finally:producer.close()
    original_frames=sum((src/("raw."+k)).stat().st_size for k in ("frames","offsets"))
    report=dict(case=case,records=n,cuts=len(dates),true_signed_size=signed,word_file_bytes=physical,
                aux_words=publisher.kept,write_once_native_cells=sum(count_at(n,h) for h in range(n.bit_length())),
                allocated_file_blocks_bytes=sum(f.stat().st_blocks*512 for f in target.iterdir()),
                raw_frames_offsets_bytes=original_frames,context_bytes=len(wire),
                complete_raw_bytes=original_frames+physical+len(wire),
                original_all_perfect_bytes=original_frames+(src/"raw.perfect").stat().st_size+len(wire),
                root_and_carry_joins=publisher.joins,online_build_cpu=build_cpu,early_live_points=partial,proof_worst=out)
    (path/"causal-raw-levels.json").write_text(json.dumps(report,indent=2)+"\n")
    print(case,n,publisher.kept,report["complete_raw_bytes"],out["hashes"],flush=True)


if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("case",choices=NAMES)
    run(cli.parse_args().case)
