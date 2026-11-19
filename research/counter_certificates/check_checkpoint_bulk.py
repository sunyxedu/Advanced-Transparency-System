"""Authenticate a public raw history in one directory job with shared, independently resolved source receipts."""

import argparse
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import pack
import subprocess
import sys

from check_checkpoint_service import prove
from check_ct_certified_service import policy
from check_vindex_history import rejected
import checkpoint_manifest as cm
import checkpoint_service as svc
import checkpoint_shared_cut as spatial
import compact_checkpoint_query as cold
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path,verify_consistency


def check(a):
    corpus=a.corpus.read_bytes()
    verify=[sys.executable,a.verifier,"verify-prefix","--log",a.ct_log] if a.ct else [a.verifier,"verify-prefix"]
    subprocess.run(verify,input=corpus,check=True,capture_output=True)
    raw=[b64decode(s,validate=True) for s in json.loads(corpus)["Texts"]]
    tree=Directory(TreeHash,True)
    for r in raw:
        tree.append_leaf(TreeHash.leaf(r))
    ids=json.loads((a.images/"bulk.json").read_bytes())
    mapper=sha256(a.wasm.read_bytes()).digest()
    assert ids["policy"] == mapper.hex()
    source,blocks,total_seconds=[],[],0.0
    end=0
    for folder in a.blocks:
        meta=json.loads((folder/"source.json").read_bytes())
        assert meta["base"]==end and meta["source_image"]==ids["source"]
        start,end=end,end+meta["count"]
        receipt=folder/"source.receipt"
        public=verified_journal(a.host,ids["source"],receipt)
        assert public==(folder/"source.expected").read_bytes() and tree.at(end).root.hex()==meta["root_at_end"]
        blocks.append((start,end,public))
        total_seconds+=meta["seconds"]
        source.append(receipt)
    with policy(a.reader,a.wasm,mapper) as project:
        labels=project(raw[:end])
    native=[]
    for start,stop,public in blocks:
        m,rows=cm.make(mapper,start,raw[start:stop],labels[start:stop])
        assert m.statement()==public
        native.append((m,rows,public))
    keys=sorted({k for row in labels for k in row}|{b"full-history.absent."})
    a.output.mkdir(parents=True,exist_ok=True)
    results={}
    for mode in a.modes:
        arch=svc.Archive(mode,mapper,Random(0x4e504c47),raw_view=(tree,raw))
        path=a.output/f"{mode}.input"
        with path.open("wb") as out:
            out.write(bytes([mode])+pack("<I",len(blocks)))
            for m,rows,public in native:
                tape,_=arch.ingest(m,rows,public)
                out.write(pack("<I",len(tape)))
                out.write(tape)
        split=bool(arch.index.top.rank) if mode==7 else mode in (5,6) and type(arch.index.top) is spatial.Page
        if a.require_split and mode in (5,6,7):
            assert split
        expected=b"CPROOT01"+mapper+bytes([mode])+arch.state.encode()
        journal=a.output/f"{mode}.executed"
        proof=a.output/f"{mode}.receipt"
        execute=subprocess.run([a.host,"execute",a.images/"checkpoint_bulk.bin",path,journal,*source],
                               capture_output=True,text=True,check=True)
        assert journal.read_bytes()==expected
        stats=prove(a.host,a.images/"checkpoint_bulk.bin",ids["bulk"],path,proof,expected,source)
        trusted=svc.verified_aggregate(a.host,ids["bulk"],proof,mapper,mode)
        assert trusted==arch.state
        reads=hits=positions=extensions=0
        for pin in range(end+1):
            root=tree.at(pin).root
            verify_consistency(pin,len(raw),root,tree.root(),consistency_path(tree.at(len(raw)),pin))
            for i in range(pin):
                r,p=arch.position(pin,i)
                assert svc.read_position(pin,root,i,r,p)==raw[i]
                positions+=1
            for j in range(pin+1):
                verify_consistency(j,pin,tree.at(j).root,root,arch.extension(j,pin))
                extensions+=1
            for k in keys:
                for lo,hi in {(0,pin),(pin//3,2*pin//3),(pin//2,pin),(pin,pin)}:
                    expected_rows=tuple((i,raw[i]) for i in range(lo,hi) if k in labels[i])
                    for latest in (False,True):
                        packet=cold.encode(arch,pin,k,lo,hi,latest)
                        got=cold.read(arch.p,mode,trusted,pin,root,k,lo,hi,latest,packet)
                        assert got==(expected_rows[-1:] if latest else expected_rows)
                        if pin==end and lo==0 and not latest:
                            rejected(cold.read,arch.p,mode,trusted,pin,bytes(32),k,lo,hi,latest,packet)
                        reads+=1
                        hits+=bool(got)
        results[mode]=dict(verified_reads=reads,positive=hits,raw_positions=positions,raw_extensions=extensions,
                           static_bucket_split=split,directory=arch.state.mapping.hex(),wire_bytes=path.stat().st_size,
                           execution=execute.stdout.strip(),**stats)
        print(mode,json.dumps(results[mode]),flush=True)
        report=dict(corpus=sha256(corpus).hexdigest(),public_size=len(raw),public_root=tree.root().hex(),covered=end,
                    source_ranges=[(x,y) for x,y,_ in blocks],source_seconds_common=total_seconds,images=ids,
                    original_at_covered=tree.at(end).root.hex(),keys=len(keys)-1,results=results)
        (a.output/"bulk.json").write_text(json.dumps(report,indent=2)+"\n")


if __name__ == "__main__":
    p=argparse.ArgumentParser()
    for field in ("verifier","corpus","reader","wasm","host","images","output"):
        p.add_argument(field,type=Path)
    p.add_argument("blocks",nargs="+",type=Path)
    p.add_argument("--ct",action="store_true")
    p.add_argument("--ct-log",choices=("argon","sabre"),default="argon")
    p.add_argument("--modes",nargs="+",choices=(4,5,6,7),type=int,default=(5,4,6))
    p.add_argument("--require-split",action="store_true")
    check(p.parse_args())
