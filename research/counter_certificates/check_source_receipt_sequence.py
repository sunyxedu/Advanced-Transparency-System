"""Verify an online series of true source receipts and the fully charged retrospective public-control union."""

from copy import copy
from hashlib import sha256
import json
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
from time import process_time, perf_counter

from check_carry_sha_group_service import Data
from check_ordered_catalog_crossover import raw_packet
from check_source_receipt_transport import AREA,BIN,OLD,REPO,decode,digest,encode,record,split,verify
from mapper_directory_service import original_frames
from multihead_repair_receiver import best_transport
from packed_digit_runs import require


def actual():
    cases={}
    for case in ("go","sabre"):
        s=Data(case);d=s.data
        cfg=decode((AREA/d.name/"public").read_bytes())
        steps=[]
        try:
            for i,t in enumerate(d.dates[1:],1):
                e,raw=i,d.pins[i-1][1]
                key=max(sorted(d.ps),key=lambda k:sum(p<t for p in d.ps[k]))
                qs=[[e,t,raw,key,0,t,True],[e,t,raw,b"!never-source-pool!",0,t,False]]
                scope=copy(s.db)
                scope.views={k:v[:i+1] for k,v in s.db.views.items()}
                scope.raw=s.db.raw[:t];scope.labels=s.db.labels[:t]
                material,_=original_frames(scope,[[z[1],z[2],z[3],z[4],z[5],z[6]] for z in qs])
                cert=d.steps[i-1][2]
                packet=[b"OCcarry1",cert,s.links[i],material]
                rawwire=raw_packet(s.fixture,t)
                steps.append((case,cfg,t,qs,packet,rawwire))
        finally:d.raw.close()
        cases[case]=steps
    return [rows[j] for j in range(max(map(len,cases.values()))) for rows in cases.values() if j<len(rows)]


def roots(cert):
    n=12+4*int.from_bytes(cert[4:12],"little")
    return cert[n:n+32].hex()


def grouped(receipts,control,folder,label):
    inventory=folder/(label+".files")
    inventory.write_text("".join(str(path.resolve())+"\n" for path in receipts))
    bank=folder/(label+".cache")
    start=perf_counter()
    p=run([BIN,"pool",control,inventory,bank],capture_output=True,check=True)
    wall=perf_counter()-start
    stats={k:int(v) for entry in p.stdout.decode().split() for k,v in [entry.split("=")]}
    stats.update(file_bytes=bank.stat().st_size,build_and_reread_wall_s=wall)
    return bank,stats


def pack(obj,bank,folder,label):
    original=folder/"receipt";original.write_bytes(obj[1])
    output=folder/(label+".encoded")
    cmd=[BIN,"pack-bank","positions","radix",bank] if bank else [BIN,"pack","positions","radix"]
    run([*cmd,original,output],check=True,capture_output=True)
    encoded=output.read_bytes()
    recovered=folder/"recovered"
    cmd=[BIN,"unpack-bank",bank] if bank else [BIN,"unpack"]
    run([*cmd,output,recovered],check=True,capture_output=True)
    require(recovered.read_bytes()==obj[1],"original independent receipt did not reconstruct")
    token,_=best_transport(encoded)
    suffix,_=best_transport([obj[0],*obj[2:]])
    separate=split(token,suffix)
    together,_=best_transport([obj[0],encoded,*obj[2:]])
    result=min((separate,together),key=len)
    (folder/(label+".wire")).write_bytes(result)
    return result


def run_sequence():
    dest=AREA/"sequence";dest.mkdir(exist_ok=True)
    steps=actual()
    histories={}
    state={}
    report=[]
    raw_answers={}
    for j,(case,cfg,cut,questions,obj,baseline) in enumerate(steps):
        folder=dest/str(j);folder.mkdir(exist_ok=True)
        original=folder/"receipt";original.write_bytes(obj[1])
        ident=roots(obj[1]);history=histories.setdefault(ident,[])
        gold,_=verify(cfg,questions,"raw",baseline,folder)
        raw_answers[case,cut]=digest(encode(gold))
        independent=pack(obj,None,folder,"independent")
        prior=state.get(ident)
        online=pack(obj,prior,folder,"online") if prior else independent
        for wire,bank in ((independent,None),(online,prior)):
            actual_answers,_=verify(cfg,questions,"carry",wire,folder,bank=bank)
            require(actual_answers==gold,"different result with previously paid public-control knowledge")
        history.append(original)
        state[ident],stats=grouped(history,ident,folder,"after")
        report.append(dict(case=case,cut=cut,code=ident,source_sha256=digest(obj[1]),actual_signed_size=gold[0],
                           answer_sha256=raw_answers[case,cut],raw_query_bytes=len(baseline),
                           independent=len(independent),online=len(online),prior_cache_bytes=prior.stat().st_size if prior else 0,
                           prefix_geometry=stats))
    installations={}
    for root,bank in state.items():
        wire,compression=best_transport(bank.read_bytes())
        installations[root]=dict(wire=len(wire),file=bank.stat().st_size,codec=compression)
    for j,(case,cfg,t,questions,obj,_) in enumerate(steps):
        folder=dest/str(j);bank=state[roots(obj[1])]
        retrospective=pack(obj,bank,folder,"joint")
        checked,_=verify(cfg,questions,"carry",retrospective,folder,bank=bank)
        require(digest(encode(checked))==raw_answers[case,t],"retrospective bundle changed original scope")
        report[j]["joint_without_install"]=len(retrospective)
    result=dict(steps=report,code_bank=installations,independent=sum(r["independent"] for r in report),
                online=sum(r["online"] for r in report),
                offline_including_all_banks=sum(r["joint_without_install"] for r in report)+sum(v["wire"] for v in installations.values()),
                raw_from_genesis_each_query=sum(r["raw_query_bytes"] for r in report))
    record(dest/"report.json",result)
    print({k:v for k,v in result.items() if type(v) is int},flush=True)


if __name__=="__main__":
    run_sequence()
