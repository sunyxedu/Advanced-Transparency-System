"""Measure and verify receipt-free cold raw/WASM replay over exactly the original historical cutoff calendar."""

import argparse
import json
import lzma
from pathlib import Path
import subprocess

from check_ct_certified_service import policy
import external_prefix_caps as caps
from monotone_graph import Reader
import shared_manifest_source as source
import shared_window_genesis as replay
import shared_window_genesis_head as head
from source_public_sample import load as corpus


def brotli_bytes(data,*,compress):
    code=("const fs=require('node:fs'),z=require('node:zlib'),d=fs.readFileSync(0);"+
          ("const b=z.brotliCompressSync(d,{params:{[z.constants.BROTLI_PARAM_QUALITY]:11}});"+
           "if(!z.brotliDecompressSync(b).equals(d))process.exit(1);fs.writeFileSync(1,b)" if compress else
           "fs.writeFileSync(1,z.brotliDecompressSync(d,{maxOutputLength:1073741824}))"))
    return subprocess.run(["node","-e",code],input=data,capture_output=True,check=True).stdout


def price(folder,alternate):
    original=Path("tmp/checkpoint-boundaries-2026-11-19/sabre8192.json")
    s=corpus(original.read_bytes(),Path(__file__).resolve().parent/"ct_public_prefix.py","sabre")
    link=caps.decode((folder/"sabre/256/signed").read_bytes())
    result={}
    for n in range(256,641,16):
        signed=head.prove("sabre",link,s.tree,n,None)
        rows=s.rows[:n]
        wire,stats=replay.pack(signed,rows,None)
        decoded=replay.unpack(wire,n)
        assert decoded[0]==signed and tuple(decoded[1])==rows and decoded[2] is None
        out=dict(standard=len(wire),raw_bytes=sum(map(len,rows)),signed_proof=len(caps.encode(signed)),chosen=stats)
        if alternate and 400<=n<=528:
            import zstandard
            prices={}
            for layout in range(3):
                data=caps.encode([signed,replay.record_tape(rows,layout),None])
                z=zstandard.ZstdCompressor(level=22).compress(data)
                b=brotli_bytes(data,compress=True)
                x=lzma.compress(data,preset=9)
                assert zstandard.ZstdDecompressor().decompress(z)==lzma.decompress(x)==data
                for label,blob in (("zstd22",z),("brotli11",b),("xz9",x)):
                    prices[label]=min(prices.get(label,len(blob)+4),len(blob)+4)
            out["alternative_codecs"]=prices
        result[n]=out
    return result


def actual(folder,n,*,root=Path("tmp"),require_issuers=False):
    # All previously measured raw heads and genuine old issuer roots are supplied in the request.
    # A presently unsealed new aux root is an explicitly computed experimental pin.
    from original_extension_indexes import build_case
    known=build_case("sabre",256,folder=folder,root=root)
    s=corpus((root/"checkpoint-boundaries-2026-11-19/sabre8192.json").read_bytes(),
             Path(__file__).resolve().parent/"ct_public_prefix.py","sabre")
    dest=folder/"sabre"/str(n)
    normalized=Reader((dest/"normalized").read_bytes())
    assert normalized.take(8)==source.TAG
    base=0
    frames=[]
    while normalized.at<len(normalized.data):
        m=source._payload(normalized,known.trust.policy,base,normalized.number(4),normalized.number(4))
        frames.append(m)
        base+=m.count
    assert base==n
    _,bis,_,groups=source._histories(known.trust,frames)
    assert bis[:len(known.ordinary.states)]==known.ordinary.states and groups[:len(known.views["grouped"])]==tuple(known.views["grouped"])
    calendar=[v.state.size for v in bis[1:]]
    rows=s.rows[:n]
    link=caps.decode((dest/"signed").read_bytes())
    signed=head.prove("sabre",link,s.tree,n,None)
    wire,metrics=replay.pack(signed,rows,None)
    (dest/"public-genesis.wire").write_bytes(wire)
    alternate=min((b"GRB"+bytes([i])+brotli_bytes(caps.encode([signed,replay.record_tape(rows,i),None]),compress=True)
                   for i in range(3)),key=len)
    (dest/"public-genesis-br.wire").write_bytes(alternate)
    assert alternate[:3]==b"GRB" and alternate[3]<3
    # The restored original raw CBOR is CI-checked by the same actual issuer/calendar/mapper reader.
    expanded=replay.TAG+alternate[3:4]+brotli_bytes(alternate[4:],compress=False)
    certified=all((dest/"indexes"/(k+".receipt")).is_file() for k in ("ordinary","grouped"))
    if require_issuers:
        assert certified
    if certified:
        true=build_case("sabre",n,folder=folder,root=root)
        assert [v.state for v in bis]==true.views["ordinary"] and tuple(true.views["grouped"])==groups
    with policy(known.reader,known.wasm,known.trust.policy) as project:
        labels=project(rows)
    positive=next(iter(next(names for names in reversed(labels) if names)))
    tests={}
    for kind in ("ordinary","grouped"):
        requests=[]
        for e,size in enumerate([0,*calendar]):
            aux=bis[e].state.mapping if kind=="ordinary" else groups[e].root
            for key in (positive,b"missing-sabre-original-key"):
                for low,last in ((0,False),(max(0,size-16),False),(0,True)):
                    requests.append([e,size,s.tree.at(size).root,key,low,size,last,aux])
        truth=[]
        for _,_,_,key,lo,hi,last,_ in requests:
            hit=[(p,rows[p]) for p in range(lo,hi) if key in labels[p]]
            truth.append(tuple(hit[-1:] if last else hit))
        answers,work=replay.read(known.trust,kind,calendar,requests,wire,known.reader,known.wasm,known.notes,transport_batch=256)
        assert tuple(answers)==tuple(truth)
        assert tuple(replay.read(known.trust,kind,calendar,requests,expanded,known.reader,known.wasm,known.notes,transport_batch=256)[0])==tuple(truth)
        tests[kind]=dict(queries=len(requests),answers=sum(map(len,answers)),native_aux_roots=len(bis),
                         terminal_aux=(bis[-1].state.mapping if kind=="ordinary" else groups[-1].root).hex(),
                         old_through=256,work=work)
    return dict(records=n,standard_wire=len(wire),brotli_wire=len(alternate),wire_metrics=metrics,
                compared_actual_target_issuers=certified,calendar=calendar,kinds=tests)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("price","verify"))
    p.add_argument("--end",type=int,default=464)
    p.add_argument("--alternative",action="store_true")
    p.add_argument("--require-issuers",action="store_true")
    p.add_argument("--folder",type=Path,default=Path("tmp/large-original-source-2026-11-22"))
    a=p.parse_args()
    print(json.dumps(price(a.folder,a.alternative) if a.action=="price" else
                     actual(a.folder,a.end,require_issuers=a.require_issuers),sort_keys=True))
