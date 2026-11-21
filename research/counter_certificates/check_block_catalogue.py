"""Authenticate a block catalogue, an older global view, and real historical raw records."""

import argparse
import cbor2
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from statistics import median
from struct import pack
import subprocess

import block_catalogue as cat
import catalogue_query as lookup
from check_checkpoint_service import prove
from check_ct_certified_service import policy
from check_vindex_history import rejected
import checkpoint_manifest as cm
import checkpoint_service as svc
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import fork_checkpoint as fork
import lagged_view as lag
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path,verify_consistency
from rfc_interval_store import Records
from query_receipts import choose
from source_key_classes import partition,source_input
from source_public_sample import load
import view_certificate as pair


def windows(arch,catalog,tail,head,tree,labels,pins,view_cost):
    compact=[]
    flat=[]
    only=[]
    source=fork.source_journal(head.stages.policy,head.stages.size,head.stages.epochs,head.stages.final_chain)
    genesis=svc.Archive(9,head.stages.policy,Random(177),raw_view=(tree,arch.records))
    s0=lag.anchors(source,None,head.stages.policy,9)
    from_source=lookup.connect(s0,source,catalog.journal(),tuple(h for _,h,_ in catalog.peaks),None)
    queries=0
    keys=sorted({k for v in labels for k in v}|{b"no-such-catalogue-key."})
    for pin in pins:
        raw_root=tree.at(pin).root
        for k in keys:
            for lo in sorted({0,pin//2,pin}):
                truth=tuple((i,arch.records[i]) for i in range(lo,pin) if k in labels[i])
                for latest in (False,True):
                    x=lookup.encode(arch,catalog,pin,k,lo,pin,latest)
                    z=lookup.encode(genesis,catalog,pin,k,lo,pin,latest)
                    y=lag.open_tail(arch,tail,pin,k,lo,pin,latest)
                    want=truth[-1:] if latest else truth
                    assert lookup.read(arch.p,head,pin,raw_root,k,lo,pin,latest,x)==want
                    assert lookup.read(genesis.p,from_source,pin,raw_root,k,lo,pin,latest,z)==want
                    assert lag.read(arch.p,head.stages,pin,raw_root,k,lo,pin,latest,y)==want
                    size=sum(len(v) for _,v in want)
                    only.append(len(z)-size)
                    compact.append(len(x)-size)
                    flat.append(len(y)-size)
                    queries+=1
    best,picks=choose(only,compact,view_cost)
    gains=[max(0,a-b) for a,b in zip(only,compact,strict=True)]
    return dict(queries=queries,extra_view_bytes=view_cost,source_only_median_nonpayload_bytes=median(only),
                source_only_total=sum(only),always_view_total=sum(compact)+view_cost,best_total=best,
                choose_view_queries=len(picks),one_query_earns_view=sum(g>view_cost for g in gains),
                total_optional_savings_before_receipt=sum(gains),catalogue_median_nonpayload_bytes=median(compact),flat_median_nonpayload_bytes=median(flat),
                catalogue_max_nonpayload_bytes=max(compact),flat_max_nonpayload_bytes=max(flat))


def component():
    rng=Random(1841)
    catlog=cat.Catalogue(bytes(32))
    tree=Directory(TreeHash,True)
    maps=ranges=0
    for i in range(1,75):
        n=rng.randrange(1,8)
        raw=[rng.getrandbits(64).to_bytes(8,"big") for _ in range(n)]
        labels=[rng.sample([bytes([65+j]) for j in range(18)],rng.randrange(0,6)) for _ in raw] if i%5 else [[] for _ in raw]
        m,rows=cm.make(bytes(32),tree.count,raw,labels)
        catlog.append(m,rows)
        for v in raw: tree.append_leaf(TreeHash.leaf(v))
        peaks=tuple(v for _,v,_ in catlog.peaks)
        assert cat.original_root(tree.count,catlog.peaks[-1][2],peaks)==tree.root()
        rejected(cat.original_root,tree.count,bytes(32),peaks)
        rec=catlog.records[-1]
        block=catlog.maps[-1]
        for k in {0,(1<<256)-1,*block.keys,*(k^1 for k in block.keys)}:
            op=block.open(k)
            found=cat.read_map(rec,k,op)
            n=block.node(k)
            assert found==(() if n is None else (n.ref,))
            if op:
                rejected(cat.read_map,rec,k,[op[0],op[1],op[2]+bytes(32)])
            maps+=1
        for a in range(i):
            for b in {a+1,i,(a+i+1)//2}:
                proof=catlog.open_range(a,b)
                records=catlog.records[a:b]
                cat.read_range(i,catlog.root,a,records,proof)
                rejected(cat.read_range,i,catlog.root,a,records,proof+b"\0")
                ranges+=1
    return dict(map_checks=maps,range_checks=ranges)


def run(a):
    data=a.corpus.read_bytes()
    sample=load(data,a.verifier,a.ct_log)
    assert sample.base==0 and a.cuts and a.cuts[-1]<=sample.end and all(x<y for x,y in zip([0]+a.cuts,a.cuts))
    assert (a.anchor==0)==(a.old_receipt is None) and 0<=a.anchor<=len(a.cuts)
    policy_id=sha256(a.wasm.read_bytes()).digest()
    catalog=cat.Catalogue(policy_id)
    arc=svc.Archive(9,policy_id,Random(177),raw_view=(sample.tree,Records(0,sample.rows)))
    frames,labels,tail=[],[],[]
    with policy(a.reader,a.wasm,policy_id) as project:
        for i,(start,end) in enumerate(zip([0]+a.cuts,a.cuts),1):
            records=sample.slice(start,end)
            names=project(records)
            labels.extend(names)
            m,rows=cm.make(policy_id,start,records,names)
            catalog.append(m,rows)
            frames.append(source_input(start,records,partition(names)) if a.fused else pair.frame(m,11,bytes(4)))
            if i<=a.anchor: arc.ingest(m,rows,m.statement(),stride=a.stride)
            else: tail.append(lag.Block.from_rows(m,rows))
    n,epochs=catalog.size,len(a.cuts)
    s=fork.source_journal(policy_id,n,epochs,catalog.chain)
    latest_prog=a.images/("checkpoint-catalogue.compact.bin" if a.fused else "checkpoint_view.bin")
    latest_id=(a.images/("source.id" if a.fused else "view.id")).read_text().strip()
    a.output.mkdir(exist_ok=True,parents=True)
    tape=a.output/"session.input"
    tape.write_bytes(pair.session_input(frames))
    expected=(b"CPSCAT01" if a.fused else b"CPVIEW01")+s+catalog.journal()
    journal=a.output/"session.journal"
    cmd=subprocess.run([a.host,"execute",latest_prog,tape,journal],capture_output=True,text=True)
    if cmd.returncode: raise RuntimeError(cmd.stderr[-1800:])
    assert journal.read_bytes()==expected
    if not a.fused:
        source_id=(a.source_images/"source.id").read_text().strip()
        src=a.sources/str(epochs)/"source.receipt"
        assert verified_journal(a.host,source_id,src)==s
    old_id=None
    if a.old_receipt:
        old_id=(json.loads((a.old_images/"images.json").read_bytes())["wrapper"] if a.fork_anchor else
                (a.old_images/"view.id").read_text().strip())
    peaks=tuple(h for _,h,_ in catalog.peaks)
    anchor=lookup.anchor_path(catalog,a.anchor)
    metrics={}
    if a.prove:
        receipt=a.output/"catalogue.receipt"
        metrics=prove(a.host,latest_prog,latest_id,tape,receipt,expected,[])
        head=lookup.certified(a.host,policy_id,9,latest_id if a.fused else source_id,receipt if a.fused else src,
                              old_id,a.old_receipt,peaks,anchor,catalogue_image=None if a.fused else latest_id,
                              catalogue_receipt=None if a.fused else receipt,fork_anchor=a.fork_anchor)
    else:
        chain=catalog.records[a.anchor-1].chain if a.anchor else fork.EMPTY_CHAIN
        stages=lag._anchors(s,policy_id,9,arc.state,a.anchor,chain)
        head=lookup.connect(stages,s,catalog.journal(),peaks,anchor)
    assert head.raw==sample.tree.at(n).root and head.stages.state==arc.state and head.stages.start_epoch==a.anchor
    if anchor is not None:
        rejected(lookup.connect,head.stages,s,catalog.journal(),peaks,[anchor[0],anchor[1]+bytes(32)])
    pins=sorted({0,n,*a.cuts,*(i*n//18 for i in range(19))})
    for pin in pins:
        verify_consistency(pin,sample.end,sample.tree.at(pin).root,sample.tree.at(sample.end).root,consistency_path(sample.tree.at(sample.end),pin))
    extra=a.old_receipt.stat().st_size+len(cbor2.dumps(anchor)) if a.old_receipt else 0
    results=windows(arc,catalog,tail,head,sample.tree,labels,pins,extra)
    packet=cbor2.loads(lookup.encode(arc,catalog,n,b"no-such-catalogue-key.",0,n,False))
    if a.anchor<epochs:
        assert packet[4] is not None
        packet[4][1].pop()
        rejected(lookup.read,arc.p,head,n,head.raw,b"no-such-catalogue-key.",0,n,False,cbor2.dumps(packet))
    results.update(genuine=a.prove,size=n,epochs=epochs,stable=arc.state.size,fused=a.fused,execution=cmd.stdout.strip(),
                   metrics=metrics,corpus=sha256(data).hexdigest(),program=latest_id,anchor_witness=len(cbor2.dumps(anchor)),
                   raw_peak_bytes=32*len(peaks),flat_tail_words=sum(b.weight for b in tail))
    (a.output/"result.json").write_text(json.dumps(results,indent=2)+"\n")
    return results


if __name__=="__main__":
    p=argparse.ArgumentParser()
    sub=p.add_subparsers(dest="action",required=True)
    sub.add_parser("local")
    a=sub.add_parser("source")
    for field in ("verifier","corpus","reader","wasm","host","images","output"):
        a.add_argument(field,type=Path)
    a.add_argument("--cuts",type=int,nargs="+",required=True)
    a.add_argument("--ct-log",choices=("argon","sabre"))
    a.add_argument("--anchor",type=int,default=0)
    a.add_argument("--old-receipt",type=Path)
    a.add_argument("--old-images",type=Path)
    a.add_argument("--stride",type=int)
    a.add_argument("--fork-anchor",action="store_true")
    a.add_argument("--fused",action="store_true")
    a.add_argument("--prove",action="store_true")
    a.add_argument("--source-images",type=Path)
    a.add_argument("--sources",type=Path)
    args=p.parse_args()
    if args.action=="source" and not args.fused and (args.source_images is None or args.sources is None):
        p.error("existing source checkpoints are required for a separate block catalogue")
    if args.action=="source" and args.old_receipt and args.old_images is None:
        p.error("a pinned stable-view image is required")
    print(json.dumps(component() if args.action=="local" else run(args),indent=2))
