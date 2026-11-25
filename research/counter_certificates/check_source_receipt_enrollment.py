"""Charge official code-table generation, equal control banks, and strict original fused-source responses."""

from functools import lru_cache
import json
import lzma
from pathlib import Path
from subprocess import run
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from check_causal_cochange_origin import public
from check_carry_sha_group_service import Data
from check_signed_native_hard import raw_sides
from check_ordered_catalog_crossover import raw_packet
from check_source_receipt_transport import AREA,BIN,FQ,LABELS,OLD,REPO,candidates,decode,digest,encode,panel,record,split,verify
from incidence_query import serve
from multihead_repair_receiver import best_transport
from ordered_catalog_cold_crossover import best,unpack
from original_extension_indexes import build_case
from packed_digit_runs import require
from rfc_catalog_query import inclusion_path
import fused_frequency_source as fused
import shared_window_genesis_head as raw_auth


OFFICIAL=AREA/"official"
PROGRAMS={"join":"be90046f2f27635c10f4b440c21cec1ab9be7c0ceedbcb771be8e62a47b6ef4a",
          "resolve":"f8d1a9137a554402c2d05f3508c41642dde583520e481319042a4655695f8a51"}


def setup():
    installed=next((Path.home()/".cargo/registry/src").glob("*/risc0-circuit-recursion-control-zkrs-4.1.0/src/zkrs.tar.xz"))
    OFFICIAL.mkdir(exist_ok=True,parents=True)
    with tarfile.open(installed) as package:
        for name,root in PROGRAMS.items():
            raw=package.extractfile(name+".zkr").read()
            zkr=OFFICIAL/(name+".zkr")
            zkr.write_bytes(raw)
            zipped=lzma.compress(raw,preset=6)
            zkr.with_suffix(".xz").write_bytes(zipped)
            cores="60-63" if name=="join" else "64-67"
            with (OFFICIAL/(name+".log")).open("wb") as f:
                run(["/usr/bin/time","-f","%e %U %S %M","-o",OFFICIAL/(name+".time"),"taskset","-c",cores,
                     BIN,"public-code",zkr,"18","65536","4",root,OFFICIAL/(name+".layer"),OFFICIAL/(name+".full")],
                    stdout=f,stderr=f,check=True)


def programs():
    rows={}
    for code,root in PROGRAMS.items():
        data=(OFFICIAL/(code+".zkr")).read_bytes()
        wall,user,sys,rss=(OFFICIAL/(code+".time")).read_text().split()
        rows[code]=dict(root=root,official_bytes=len(data),official_sha256=digest(data),
                        compressed_program_bytes=(OFFICIAL/(code+".xz")).stat().st_size,
                        checked_layer_bytes=(OFFICIAL/(code+".layer")).stat().st_size,
                        checked_full_bytes=(OFFICIAL/(code+".full")).stat().st_size,
                        compilation_wall_s=float(wall),process_cpu_s=float(user)+float(sys),max_rss_kib=int(rss),
                        native_measurement=(OFFICIAL/(code+".log")).read_text().strip())
    return rows


def source_program(cert):
    words=int.from_bytes(cert[4:12],"little")
    start=12+4*words
    root=cert[start:start+32].hex()
    return next((code for code,k in PROGRAMS.items() if k==root),None)


@lru_cache(None)
def transform(cert,mode,kind):
    name=source_program(cert)
    require(name is not None,"unregistered fixed source-control program in this experiment")
    if kind=="level-512":
        bank=AREA/"control"/PROGRAMS[name]/kind
    elif kind in ("layer","full"):
        bank=OFFICIAL/(name+"."+kind)
    else:bank=None
    with TemporaryDirectory() as d:
        p=Path(d)
        (p/"original").write_bytes(cert)
        command=[BIN,"pack-bank",mode,"radix",bank] if bank else [BIN,"pack",mode,"radix"]
        run([*command,p/"original",p/"compressed"],check=True,capture_output=True)
        command=[BIN,"unpack-bank",bank] if bank else [BIN,"unpack"]
        run([*command,p/"compressed",p/"recovered"],check=True,capture_output=True)
        require((p/"recovered").read_bytes()==cert,"charged control altered the genuine receipt")
        data=(p/"compressed").read_bytes()
    wire,codec=best_transport(data)
    return bank,data,wire,codec


def price(cfg,case,label,method,qs,wire,gold,folder,kinds):
    original=unpack(wire)
    tag,cert,*extra=original
    suffix,_=best_transport([tag,*extra])
    out={}
    for kind in kinds:
        methods=("forward","positions","state") if kind in ("none","full") else ("positions",)
        for mode in methods:
            bank,obj,paid,codec=transform(cert,mode,kind)
            sep=split(paid,suffix)
            whole,ac=best_transport([tag,obj,*extra])
            packet,frame=min(((whole,"whole-"+ac),(sep,"split-"+codec)),key=lambda x:len(x[0]))
            returned,wall=verify(cfg,qs,method,packet,folder,bank=bank)
            require(returned==gold,"installed public bank changed the signed original source query")
            key=kind+"-"+mode
            (folder/(method+"-"+key+".wire")).write_bytes(packet)
            out[key]=dict(bytes=len(packet),cert_transport=len(obj),compressed_cert=len(paid),frame=frame,
                          actual_setup_file=bank.stat().st_size if bank else 0,decoded=digest(encode(returned)),wall_s=wall)
    return out


def fused_cases():
    folder=AREA/"fused16"
    folder.mkdir(exist_ok=True)
    cfg=decode((AREA/"sabre464"/"public").read_bytes())
    receipt=fused.AREA/"sabre16/spans/receipt"
    ref=fused.original("sabre",16)
    origin=build_case("sabre",464)
    link=raw_auth.prove(origin.trust.origin,origin.signature,origin.tree,16,public("sabre")[-1],digest_only=True)
    current=Data("sabre")
    report={}
    try:
        for i,(snap,view) in enumerate(zip(ref.snaps,ref.views,strict=True),1):
            t=view.size
            key=max(sorted({k for row in ref.labels for k in row}),key=lambda k:sum(k in row for row in ref.labels[:t]))
            cut,positions=serve(ref.owner,snap,t,key,0,t)
            bodies=[ref.records[p] for p in positions]
            rawpath=raw_sides(SimpleNamespace(n=t,root=view.raw,subroot=ref.raw.at(t).subroot),positions,ref.records)
            hist=b"".join(inclusion_path(ref.history.at(2),i-1)) if i<2 else b""
            q=[i,t,view.raw,key,0,t,False]
            path=[[view.wire() if i<2 else None,hist,cut,bodies,rawpath]]
            obj=[b"DFQserve",receipt.read_bytes(),link,path]
            old=best(obj,best_transport(obj[1])[0])[0]
            raw=raw_packet(current.fixture,t)
            gold,_=verify(cfg,[q],"raw",raw,folder)
            output=folder/str(t)
            output.mkdir(exist_ok=True)
            (output/"query").write_bytes(encode([*q,True]))
            (output/"raw.wire").write_bytes(raw)
            (output/"fused.wire").write_bytes(old)
            require(verify(cfg,[[*q,True]],"fused",old,folder)[0]==gold,"fused strict control mismatch")
            result=price(cfg,"sabre",str(t),"fused",[[*q,True]],old,gold,output,("none","level-512","layer","full"))
            report[str(t)]=dict(signed_size=gold[0],rows=len(positions),raw=len(raw),original=len(old),
                                original_receipt=digest(obj[1]),strict_payloads=True,options=result)
    finally:current.data.raw.close()
    record(folder/"banked.json",report)
    print("fused",[(k,v["raw"],v["original"],v["options"]["none-positions"]["bytes"],
                   v["options"]["full-positions"]["bytes"]) for k,v in report.items()],flush=True)


def run_case(case):
    name="sabre464" if case=="sabre" else "go144"
    path=AREA/name;cfg=decode((path/"public").read_bytes())
    for label in LABELS:
        old=OLD/name/label
        qs=decode((path/label/"questions").read_bytes())
        gold,_=verify(cfg,qs,"raw",(old/"raw.wire").read_bytes(),path)
        result={}
        for method,wire in candidates(old,label,case).items():
            result[method]=price(cfg,case,label,method,qs,wire,gold,path/label,("none","level-512","layer","full"))
        record(path/label/"banked.json",result)
        print(case,label,{m:(v["none-positions"]["bytes"],v["level-512-positions"]["bytes"],v["full-positions"]["bytes"])
              for m,v in result.items()},flush=True)


if __name__=="__main__":
    import sys
    action=sys.argv[1]
    if action=="build":setup()
    elif action=="fused":fused_cases()
    elif action in ("sabre","go"):run_case(action)
    else:raise ValueError("unknown enrolled source experiment")
    record(OFFICIAL/"verified.json",programs())
