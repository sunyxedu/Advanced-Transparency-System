"""Publish, restore, and query the raw mapper and a chosen directory in the same proved execution."""

import argparse
from base64 import b64decode,b64encode
from bisect import bisect_left,bisect_right
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import pack,unpack
import subprocess

from check_ct_certified_service import policy
from check_merkle_square_public import build
from check_merkle_square_source import native
from checkpoint_buffer import compact_ref
import checkpoint_manifest as cm
import checkpoint_service as svc
import checkpoint_wire
import compact_checkpoint_query as cold
from compact_history_read import exact_ref
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import nested_postings as hist
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path,verify_inclusion,verify_consistency,consistency_path
from rfc_interval_store import Records
from source_key_classes import partition,source_input
from source_public_sample import load


class Reference:
    def __init__(self,binary,kind=2):
        self.binary=binary
        self.kind=kind
        self.batches=[]
        self.entries=[]
        self.histories={}
        self.boundaries=[]
        self.ends=[]
        self.tree=Directory(TreeHash,True)

    def add(self,m,rows):
        self.add_rows(m.base,m.base+m.count,rows)

    def add_rows(self,base,end,rows):
        start=len(self.entries)
        batch=[]
        for k,n in rows:
            batch.append(dict(Key=b64encode(k.to_bytes(32,"big")).decode(),Value=b64encode(compact_ref(n.ref)).decode()))
            self.entries.append((k,n))
            self.histories.setdefault(k,[]).append(n)
        self.batches.append(dict(End=end,Entries=batch))
        self.ends.append(end)
        bound=pack(">QQII",base,end,start,len(self.entries))
        self.boundaries.append(bound)
        self.tree.append_leaf(TreeHash.leaf(bound))

    def journal(self,mapper,size,raw_root):
        official=native(self.binary,self.batches,[])["Digest"]
        roots=b"".join(b64decode(v,validate=True) for v in official["Roots"] or ())
        assert len(roots)==32*len(self.entries).bit_count() and official["Size"]==len(self.entries)
        return (b"MSQLIVE1"+mapper+bytes([self.kind])+pack(">Q",size)+raw_root+pack(">I",len(self.ends))+
                self.tree.root()+pack(">I",len(self.entries))+roots)

    def last_position(self,key,lo,hi):
        groups=self.histories.get(route(key),())
        index=bisect_left(groups,hi,key=lambda n:n.ref.first)-1
        if index<0 or lo==hi:
            return None
        node=groups[index]
        while node.children:
            left,right=node.children
            node=right if right.ref.first<hi else left
        return node.ref.first if node.ref.first>=lo else None

    def answers(self,public,cases,raw):
        assert public[81:85]==pack(">I",len(self.ends)) and public[85:117]==self.tree.root()
        final=dict(Size=int.from_bytes(public[117:121],"big"),
                   Roots=[b64encode(public[i:i+32]).decode() for i in range(121,len(public),32)])
        if not final["Size"]:
            assert not final["Roots"] and all(not rows for _,_,_,_,rows in cases)
            return 0
        probes,requests,indexes=[],[],{}
        claims=[]
        for key,lo,hi,latest,_ in cases:
            claimed=self.last_position(key,lo,hi) if latest else None
            claims.append(claimed)
            first=range_start(lo,hi,latest,claimed)
            if first==hi:
                requests.append(None)
                continue
            i,j=bisect_right(self.ends,first),bisect_right(self.ends,hi-1)
            for b in {i,j}:
                verify_inclusion(len(self.ends),b,TreeHash.leaf(self.boundaries[b]),public[85:117],
                                 inclusion_path(self.tree.at(len(self.ends)),b))
            a,stop,x,_=unpack(">QQII",self.boundaries[i])
            begin,z,_,y=unpack(">QQII",self.boundaries[j])
            assert a<=first<stop and begin<=hi-1<z
            request=(a,z,key)
            if request not in indexes:
                indexes[request]=len(probes)
                probes.append(dict(Low=a,High=z,Key=b64encode(route(key).to_bytes(32,"big")).decode(),
                                   NormLow=x,NormHigh=y,Kind="complete"))
            requests.append(indexes[request])
        result=native(self.binary,self.batches,probes,final,export=True)
        packets=[q["Packet"] for q in result["Queries"]]
        assert native(self.binary,[],probes,final,packets=packets)==len(probes)
        for (key,lo,hi,latest,truth),idx,claimed in zip(cases,requests,claims,strict=True):
            first=range_start(lo,hi,latest,claimed)
            nodes,roots=[],[]
            for e in (() if idx is None else packets[idx].get("Hits",())):
                k,n=self.entries[e["Pos"]]
                ref=exact_ref(b64decode(e["Value"],validate=True))
                assert k==route(key) and ref==n.ref
                nodes.append(n)
                roots.append(ref)
            opening=hist.prove(nodes,first,hi,False)
            got=hist.read(tuple(roots),first,hi,False,opening)
            if latest:
                require(tuple(j for j,_ in got)==(() if claimed is None else (claimed,)),
                        "latest position lacks a complete suffix from its claimed record")
            assert got==tuple((j,TreeHash.leaf(raw[j])) for j in truth)
        return len(probes)


def range_start(lo,hi,latest,claimed):
    require(0<=lo<=hi and (claimed is None or latest and type(claimed) is int and lo<=claimed<hi),
            "claimed latest original position outside request")
    return lo if claimed is None else claimed


def check(a):
    data=a.corpus.read_bytes()
    sample=load(data,a.verifier,a.ct_log if a.ct else None)
    assert sample.base==0 and 0<a.cuts[0] and a.cuts[-1]<=sample.end and all(i<j for i,j in zip(a.cuts,a.cuts[1:]))
    mapper=sha256(a.wasm.read_bytes()).digest()
    image=(a.images/"source.id").read_text().strip()
    marker=(a.images/"marker").read_text().strip()
    a.output.mkdir(parents=True,exist_ok=True)
    runtime=a.output/f"runtime-{'proved' if a.prove else 'execute'}-{image[:16]}-{a.po2}"
    reference=Reference(build(a,sha256_reference=True)[0]) if a.mode==8 else None
    model=None if reference else svc.Archive(a.mode,mapper,Random(0x4e504c47),raw_view=(sample.tree,Records(0,sample.rows)))
    base=0
    labels=[]
    info=[]
    for epoch,stop in enumerate(a.cuts,1):
        block=sample.slice(base,stop)
        with policy(a.reader,a.wasm,mapper) as project:
            fresh=[]
            for j in range(0,len(block),256):
                fresh.extend(project(block[j:j+256]))
        labels.extend(fresh)
        m,rows=cm.make(mapper,base,block,fresh)
        public=m.statement()
        frame=source_input(base,block,partition(fresh))+bytes([a.mode])
        if reference:
            reference.add(m,rows)
            expected=reference.journal(mapper,stop,sample.tree.at(stop).root)
        else:
            common=checkpoint_wire.prefix(a.mode,model.state,m,cm.starting_peaks(sample.tree,base),public)
            tape,_=model.ingest(m,rows,public)
            assert tape.startswith(common)
            frame+=tape[len(common):]
            expected=b"CPLIVE01"+mapper+bytes([a.mode])+model.state.encode()+pack(">I",epoch)
        paths=[a.output/f"{epoch}.{suffix}" for suffix in ("input","source","expected")]
        for path,value in zip(paths,(frame,public,expected),strict=True):
            path.write_bytes(value)
        measured=runtime/str(epoch)
        if not (measured/"step.json").exists():
            command=[a.runner,"live-prove" if a.prove else "live-execute",a.images/"checkpoint-integrated.compact.bin",marker,
                     str(a.po2),runtime]
            proc=subprocess.run(command,input=json.dumps([str(p.resolve()) for p in paths])+"\n",text=True,capture_output=True)
            if proc.returncode:
                raise RuntimeError(proc.stderr[-1400:])
        assert (measured/"journal").read_bytes()==expected
        if a.prove:
            assert verified_journal(a.host,image,measured/"source.receipt")==expected
        source_stats=json.loads((measured/"step.json").read_bytes())
        assert source_stats["epoch"]==epoch and source_stats["base"]==base and source_stats["count"]==stop-base
        keys=sorted({k for xs in labels for k in xs}|{b"integrated-source.absent."})
        pins=range(stop+1)
        if stop>64 or len(keys)>100:
            pins=sorted({0,1,base,stop//2,stop-1,stop})
            keys=sorted({b"integrated-source.absent.",*keys[::max(1,len(keys)//16)]})
        cases=[]
        positions=extensions=0
        for pin in pins:
            cut=sample.tree.at(pin)
            verify_consistency(pin,stop,cut.root,sample.tree.at(stop).root,consistency_path(sample.tree.at(stop),pin))
            verify_consistency(stop,sample.end,sample.tree.at(stop).root,sample.tree.at(sample.end).root,
                               consistency_path(sample.tree.at(sample.end),stop))
            for j in range(pin) if stop<=64 else {0,pin-1} if pin else ():
                verify_inclusion(pin,j,TreeHash.leaf(sample.rows[j]),cut.root,inclusion_path(cut,j))
                positions+=1
            for j in (range(pin+1) if stop<=64 else {0,pin//2,pin}):
                verify_consistency(j,pin,sample.tree.at(j).root,cut.root,consistency_path(cut,j))
                extensions+=1
            for key in keys:
                for lo,hi in {(0,pin),(pin//2,pin),(pin,pin)}:
                    values=tuple(i for i in range(lo,hi) if key in labels[i])
                    for latest in (False,True):
                        selected=values[-1:] if latest else values
                        cases.append((key,lo,hi,latest,selected))
                        if model:
                            state=svc.State.decode(expected[41:113])
                            packet=cold.encode(model,pin,key,lo,hi,latest)
                            got=cold.read(model.p,a.mode,state,pin,cut.root,key,lo,hi,latest,packet)
                            assert got==tuple((i,sample.rows[i]) for i in selected)
        distinct_packets=reference.answers(expected,cases,sample.rows) if reference else None
        info.append(dict(execution=source_stats,reads=len(cases),positions=positions,extensions=extensions,
                         native_range_wires=distinct_packets,journal=expected.hex()))
        report=dict(corpus=sha256(data).hexdigest(),policy=mapper.hex(),image=image,proved=a.prove,mode=a.mode,po2=a.po2,steps=info)
        (a.output/"result.json").write_text(json.dumps(report,indent=2)+"\n")
        print(a.mode,base,stop,source_stats["cycles"],source_stats["prove_seconds"],len(cases),flush=True)
        base=stop


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for name in ("verifier","corpus","reader","wasm","host","runner","images","output"):
        p.add_argument(name,type=Path)
    p.add_argument("--cuts",type=int,nargs="+",required=True)
    p.add_argument("--po2",type=int,default=19)
    p.add_argument("--mode",type=int,choices=(4,5,6,7,8,9),required=True)
    p.add_argument("--ct",action="store_true")
    p.add_argument("--ct-log",choices=("argon","sabre"),default="argon")
    p.add_argument("--prove",action="store_true")
    p.add_argument("--upstream",type=Path)
    p.add_argument("--go",type=Path,default=Path("/usr/local/go/bin/go"))
    args=p.parse_args()
    if args.mode==8 and args.upstream is None:
        p.error("the original MerkleSquare checkout is required for reference roots")
    check(args)
