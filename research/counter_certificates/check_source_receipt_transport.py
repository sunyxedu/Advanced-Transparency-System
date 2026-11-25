"""Price native receipt encodings against equal prior source authority, original signed endpoints and genuine query bytes."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from hashlib import sha256
import json
import os
from pathlib import Path
from subprocess import run
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

from check_carry_gap_restore import Case
from external_prefix_caps import decode,encode
from multihead_repair_receiver import best_transport
from ordered_catalog_cold_crossover import unpack
from packed_digit_runs import require
import raw_sha_opening


REPO=Path(__file__).resolve().parents[2]
AREA=REPO/"tmp/stock-fri-source-2026-11-25"
BIN=AREA/"target/release/stock-fri-transport"
READER=Path(__file__).with_name("source_receipt_transport.py").resolve()
OLD=REPO/"tmp/original-carry-group-sha-2026-11-25"
FQ=REPO/"tmp/frequency-bank-source-2026-11-25"
FORMS=("native","cap","forward","roots","positions")
CODINGS=("words","bits","radix")
LABELS=("historical-single","late-short-window","absence","latest-real-raw","hot-all","two_recent","all_five")


def digest(data):
    return sha256(data).hexdigest()


def record(path,obj):
    path.write_text(json.dumps(obj,indent=2)+"\n")


def config(case):
    d=Case(case)
    try:
        return [*d.cfg[:3],str(raw_sha_opening.LIB.resolve()),*d.cfg[3:7],
                (FQ/"approved/frequency_bank_source.id").read_text().strip() if case=="sabre" else None]
    finally:
        d.raw.close()


def pack_cert(receipt,mode,coding):
    with TemporaryDirectory() as d:
        p=Path(d)
        (p/"raw").write_bytes(receipt)
        run([BIN,"pack",mode,coding,p/"raw",p/"packet"],check=True,capture_output=True)
        run([BIN,"unpack",p/"packet",p/"restored"],check=True,capture_output=True)
        require((p/"restored").read_bytes()==receipt,"native receipt bytes changed")
        return (p/"packet").read_bytes()


@lru_cache(None)
def prepared(receipt):
    root=AREA/"receipts"/digest(receipt)
    root.mkdir(parents=True,exist_ok=True)
    variants={}
    def make(op):
        mode,packing=op
        token="original" if mode=="original" else mode+"-"+packing
        literal=root/(token+".receipt")
        encoded=root/(token+".wire")
        if literal.exists():
            packet=literal.read_bytes()
        else:
            packet=receipt if mode=="original" else pack_cert(receipt,mode,packing)
            literal.write_bytes(packet)
        if encoded.exists():
            compressed=encoded.read_bytes()
        else:
            compressed,codec=best_transport(packet)
            encoded.write_bytes(compressed)
        return mode,(token,packet,compressed)
    options=[("original","original")]+[(m,c) for m in FORMS for c in CODINGS]
    with ThreadPoolExecutor(max_workers=2) as pool:
        for mode,row in pool.map(make,options):
            variants.setdefault(mode,[]).append(row)
    inventory={m:[dict(layout=t,wire=len(b),compressed=len(c),sha256=digest(b)) for t,b,c in items]
               for m,items in variants.items()}
    record(root/"verified.json",inventory)
    return {mode:min(items,key=lambda row:len(row[2])) for mode,items in variants.items()}


def verify(cfg,questions,dispatch,packet,work,*,accept=True,bank=None,integrated=False,hash_cache=None):
    with TemporaryDirectory(dir=work) as tmp:
        p=Path(tmp);pub=p/"public.cbor"
        pub.write_bytes(encode([cfg,questions,dispatch,str(BIN),*([str(bank)] if bank is not None else [])]))
        if dispatch=="fused":
            # The unchanged application's installed relative registry and executable paths.
            for rel in ("tmp/horizon-projection-2026-11-21/sabre128/trust",
                        "tmp/fused-frequency-2026-11-25/approved/sabre/source.id",
                        "tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host",
                        "tmp/monotone-graph-2026-11-21/go-note/check"):
                dst=p/rel;dst.parent.mkdir(parents=True,exist_ok=True)
                src=BIN if integrated and rel.endswith("/ct-semantic-host") else REPO/rel
                dst.symlink_to(src)
        start=perf_counter()
        env=dict(os.environ)
        env.pop("ATS_SOURCE_NATIVE_CONTROL",None)
        env.pop("ATS_SOURCE_NATIVE_HASH_CACHE",None)
        if integrated and bank:env["ATS_SOURCE_NATIVE_CONTROL"]=str(bank)
        if integrated and hash_cache:env["ATS_SOURCE_NATIVE_HASH_CACHE"]=hash_cache
        proc=run([sys.executable,READER,pub,*(["--integrated"] if integrated else [])],
                 input=packet,cwd=p,capture_output=True,env=env)
        wall=perf_counter()-start
        require((proc.returncode==0)==accept,"different isolated source verdict "+proc.stderr.decode(errors="replace")[-700:])
        return (decode(proc.stdout) if accept else None),wall


def split(cert,suffix):
    return b"OZs1"+len(cert).to_bytes(4,"big")+cert+suffix


def candidates(folder,name,case):
    choices={}
    for method in ("carry","bplus","full_IV","allowed_suffix","fq"):
        paths=list(folder.glob(method+"-*.wire"))
        if not paths and method=="fq" and case=="sabre":
            paths=list((FQ/"sabre464"/"crossover"/name).glob("*.wire"))
        if paths:
            choices[method]=min((p.read_bytes() for p in paths),key=len)
    return choices


def panel(cfg,case,name,source,queries,controls,output,*,variants,all_whole=False):
    output.mkdir(parents=True,exist_ok=True)
    gold,raw_wall=verify(cfg,queries,"raw",source,output)
    decoded=digest(encode(gold))
    rows={"raw":{"bytes":len(source),"fresh_receiver_wall":raw_wall}}
    for method,original in controls.items():
        require(verify(cfg,queries,method,original,output)[0]==gold,"stored authority control changed answers")
        obj=unpack(original); receipt=obj[1]
        prepared_modes=prepared(receipt)
        suffix,_=best_transport([obj[0],*obj[2:]])
        measures={}
        for mode in variants:
            token,inner,encoded=prepared_modes[mode]
            wire=split(encoded,suffix)
            framing="split"
            if mode=="original" and len(original)<len(wire):
                wire,framing=original,"original"
            if all_whole or mode in ("original","forward","positions"):
                whole,_=best_transport([obj[0],inner,*obj[2:]])
                if len(whole)<len(wire):wire,framing=whole,"whole"
            same,elapsed=verify(cfg,queries,method,wire,output)
            require(same==gold,"different signed raw horizon or original window after receipt expansion")
            (output/(method+"-"+mode+".wire")).write_bytes(wire)
            measures[mode]=dict(bytes=len(wire),round_trip_bytes=len(wire)+len(encode(queries[0] if len(queries)==1 else queries)),
                                receipt_bytes=len(inner),separate_receipt_bytes=len(encoded),selected=token,framing=framing,
                                sha256=digest(wire),decoded_sha256=decoded,fresh_receiver_wall=elapsed)
        rows[method]=dict(receipt_sha256=digest(receipt),archive_previous_bytes=len(original),forms=measures)
    (output/"questions").write_bytes(encode(queries))
    result=dict(case=case,panel=name,external_size=gold[0],answer_counts=[len(x) for x in gold[1]],
                complete_source_answer_sha256=decoded,controls=rows)
    record(output/"report.json",result)
    print(case,name,{m:(z["forms"]["original"]["bytes"],z["forms"]["forward"]["bytes"],z["forms"]["positions"]["bytes"])
          for m,z in rows.items() if m!="raw"},flush=True)
    return result


def run_case(case,labels,all_whole):
    c=config(case);tag="sabre464" if case=="sabre" else "go144"
    output=AREA/tag
    output.mkdir(parents=True,exist_ok=True)
    (output/"public").write_bytes(encode(c))
    for name in labels:
        q=OLD/tag/name
        questions=decode((q/("queries" if (q/"queries").exists() else "query")).read_bytes())
        if isinstance(questions[0],int):questions=[questions]
        panel(c,case,name,(q/"raw.wire").read_bytes(),questions,candidates(q,name,case),output/name,
              variants=("original",*FORMS),all_whole=all_whole)


if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("case",choices=("sabre","go"))
    cli.add_argument("panels",nargs="*")
    cli.add_argument("--all-whole",action="store_true")
    args=cli.parse_args()
    run_case(args.case,args.panels or LABELS,args.all_whole)
