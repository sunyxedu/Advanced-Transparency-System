"""Interleaved native SDK and fresh complete-application checks with and without a paid public code table."""

import argparse
import json
import os
from pathlib import Path
from resource import getrusage,RUSAGE_CHILDREN
from statistics import median
from subprocess import run
from tempfile import TemporaryDirectory
from time import perf_counter

from check_source_receipt_transport import AREA,BIN,FQ,OLD,REPO,decode,digest,encode,record,verify
from check_source_receipt_enrollment import OFFICIAL,source_program
from detached_graph_read import Trust
from ordered_catalog_cold_crossover import unpack
from packed_digit_runs import require


def cases():
    for case,name,method in (("sabre464","absence","fq"),("sabre464","absence","bplus"),
                             ("go144","late-short-window","bplus"),("sabre464","all_five","fq"),
                             ("fused16","16","fused")):
        base=AREA/case/name
        cfg=decode((AREA/("sabre464" if case=="fused16" else case)/"public").read_bytes())
        if method=="fused":
            original=(base/"fused.wire").read_bytes()
            qs=[decode((base/"query").read_bytes())]
            raw=(base/"raw.wire").read_bytes()
            image=(REPO/"tmp/fused-frequency-2026-11-25/approved/sabre/source.id").read_text().strip()
        else:
            qs=decode((base/"questions").read_bytes())
            raw=(OLD/case/name/"raw.wire").read_bytes()
            original=(base/(method+"-original.wire")).read_bytes()
            image=cfg[8] if method=="fq" else cfg[6] if method=="bplus" else Trust(*cfg[0]).raw_image.hex()
        cert=unpack(original)[1]
        label=source_program(cert)
        arms={"original":(original,None)}
        for tag,filename,b in (("forward","none-forward",None),("positions","none-positions",None),
                               ("state","none-state",None),("public","full-positions",OFFICIAL/(label+".full"))):
            arms[tag]=((base/(method+"-"+filename+".wire")).read_bytes(),b)
        yield case+"-"+name+"-"+method,base,cfg,qs,raw,method,image,arms


def cpu():
    r=getrusage(RUSAGE_CHILDREN)
    return r.ru_utime+r.ru_stime


def bench_native(folder,image,arms,reps):
    results={}
    jobs=[]
    for arm,(wire,bank) in arms.items():
        raw=unpack(wire)[1];file=folder/(arm+".sdk-input")
        file.write_bytes(raw)
        for mechanism in ("stock","memo","playback","count"):
            jobs.append((arm,mechanism,file,bank))
            results[arm+"-"+mechanism]={"native_ns":[],"complete_ns":[],"process_cpu":[],"wall":[]}
    expected=None
    for r in range(-1,reps):
        offset=r%len(jobs)
        active=jobs[offset:]+jobs[:offset]
        if r%2==0:active=active[::-1]
        for arm,mechanism,file,bank in active:
            with TemporaryDirectory(dir=folder) as d:
                result=Path(d)/"journal"
                cmd=[BIN,"verify","receipt" if arm=="original" else "packet",mechanism,image,file,result,*([bank] if bank else [])]
                user=cpu();start=perf_counter();p=run(cmd,capture_output=True,check=True)
                wall=perf_counter()-start;user=cpu()-user
                journal=result.read_bytes()
            if expected is None:expected=journal
            require(journal==expected,"native SDK returned another registered journal")
            parts=list(map(int,p.stdout.split()))
            row=results[arm+"-"+mechanism]
            if r>=0:
                for k,x in zip(("native_ns","complete_ns","process_cpu","wall"),(*parts[:2],user,wall),strict=True):
                    row[k].append(x)
            info=parts[2:]
            if "hash_stats" in row:require(row["hash_stats"]==info,"unstable logical native call count")
            row["hash_stats"]=info
    for row in results.values():
        row["median_ms"]=median(row["complete_ns"])/1e6
        row["median_cpu_ms"]=1000*median(row["process_cpu"])
    return dict(journal_sha256=digest(expected),samples=results)


def bench_application(folder,cfg,qs,raw,method,arms,reps):
    rawqs=[q[:7] for q in qs]
    gold,_=verify(cfg,rawqs,"raw",raw,folder)
    trials=[("raw",raw,None,"raw","stock"),("original",*arms["original"],method,"stock"),
            ("original-memo",*arms["original"],method,"memo"),("forward",*arms["forward"],method,"playback"),
            ("positions",*arms["positions"],method,"playback"),("public",*arms["public"],method,"playback")]
    stats={k:dict(wall=[],cpu=[],bytes=len(w)) for k,w,_,_,_ in trials}
    for r in range(-1,reps):
        off=r%len(trials);order=trials[off:]+trials[:off]
        if r%2==0:order=order[::-1]
        for key,wire,bank,action,cache in order:
            begin=cpu()
            value,wall=verify(cfg,rawqs if key=="raw" else qs,action,wire,folder,bank=bank,integrated=True,hash_cache=cache)
            spent=cpu()-begin
            require(value==gold,"different complete original query or external signature scope")
            if r>=0:stats[key]["wall"].append(wall);stats[key]["cpu"].append(spent)
    for row in stats.values():
        row["median_wall"]=median(row["wall"]);row["median_cpu"]=median(row["cpu"])
    return dict(answer_sha256=digest(encode(gold)),signed_size=gold[0],results=stats)


def measure(case,core,reps):
    os.sched_setaffinity(0,{core})
    for label,_,cfg,qs,raw,method,image,arms in cases():
        if case!=label and case!="all":continue
        folder=AREA/"timings"/label
        folder.mkdir(exist_ok=True,parents=True)
        native=bench_native(folder,image,arms,reps)
        app=bench_application(folder,cfg,qs,raw,method,arms,reps)
        record(folder/"results.json",dict(core=core,rounds=reps,image=image,native=native,application=app))
        print(label,{k:round(v["median_ms"],2) for k,v in native["samples"].items() if k in
                     ("original-stock","original-memo","original-playback","forward-playback","positions-playback","public-playback")},flush=True)


if __name__=="__main__":
    cli=argparse.ArgumentParser();cli.add_argument("case");cli.add_argument("--core",type=int,default=60)
    cli.add_argument("--rounds",type=int,default=7)
    args=cli.parse_args();measure(args.case,args.core,args.rounds)
