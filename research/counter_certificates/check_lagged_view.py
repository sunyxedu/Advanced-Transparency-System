"""Verify original historical queries when the directory prefix trails the latest proved source."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from statistics import median
from struct import pack

import cbor2
from check_ct_certified_service import policy
from check_vindex_history import rejected
import checkpoint_manifest as cm
import checkpoint_service as service
from ct_cold_disclosure import TreeHash
import fork_checkpoint as fork
import lagged_view as lag
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path,verify_consistency
from rfc_interval_store import Records
from source_public_sample import load


def exercise(args):
    source_id=(args.source_images/"source.id").read_text().strip()
    view_id=(json.loads((args.view_images/"images.json").read_bytes())["wrapper"] if args.fork_anchor
             else (args.view_images/"view.id").read_text().strip())
    sample=load(args.corpus.read_bytes(),args.verifier,args.ct_log)
    policy_id=sha256(args.wasm.read_bytes()).digest()
    final=args.cuts[-1]
    assert sample.base==0 and 0<=args.anchor<len(args.cuts) and (args.anchor==0)==(args.view_receipt is None)
    actual=lag.certified(args.host,source_id,view_id,args.sources/str(len(args.cuts))/"source.receipt",
                         args.view_receipt,policy_id,args.mode,fork_anchor=args.fork_anchor)
    assert actual.size==final and actual.start_epoch==args.anchor
    arch=service.Archive(args.mode,policy_id,Random(291),raw_view=(sample.tree,Records(0,sample.rows)))
    tail,labels=[],[]
    with policy(args.reader,args.wasm,policy_id) as project:
        for epoch,(a,b) in enumerate(zip([0]+args.cuts,args.cuts),1):
            raw=sample.slice(a,b)
            mapped=project(raw)
            labels.extend(mapped)
            m,nodes=cm.make(policy_id,a,raw,mapped)
            if epoch<=args.anchor:
                arch.ingest(m,nodes,m.statement(),stride=args.stride)
            else:
                tail.append(lag.Block.from_rows(m,nodes))
    assert arch.state==actual.state
    result=query_set(arch,tail,sample.tree,labels,actual,sample.end,args.cuts)
    if args.through is not None:
        assert final<args.through<=sample.end
        with policy(args.reader,args.wasm,policy_id) as generator, policy(args.reader,args.wasm,policy_id) as reader:
            later=generator(sample.slice(final,args.through))
            all_labels=labels+later
            keys=sorted({b"missing.fresh.",*(k for xs in labels[-3:]+later[:3] for k in xs)})
            extra=0
            for pin in sorted({final+1,args.through}):
                root=sample.tree.at(pin).root
                verify_consistency(pin,sample.end,root,sample.tree.at(sample.end).root,consistency_path(sample.tree.at(sample.end),pin))
                for key in keys:
                    for lo in sorted({0,final,pin-1,pin}):
                        expected=tuple((i,sample.rows[i]) for i in range(lo,pin) if key in all_labels[i])
                        for latest in (False,True):
                            pkt=lag.open_available(arch,tail,final,pin,key,lo,pin,latest,generator)
                            got=lag.read_available(arch.p,actual,pin,root,key,lo,pin,latest,pkt,reader)
                            assert got==(expected[-1:] if latest else expected)
                            extra+=1
            result.update(original_through=args.through,raw_suffix_checks=extra)
    return result


def query_set(arch,tail,tree,labels,auth,signed_end,stops):
    end=auth.size
    keys=sorted({k for v in labels for k in v}|{b"lagged-view.absent."})
    lengths=[]
    neg=Counter()
    claims=0
    pins=sorted({0,end,*stops,*(end*i//24 for i in range(25))})
    for pin in pins:
        root=tree.at(pin).root
        verify_consistency(pin,signed_end,root,tree.at(signed_end).root,consistency_path(tree.at(signed_end),pin))
        for k in keys:
            for lo in {0,pin//2,pin}:
                truth=tuple((i,arch.records[i]) for i in range(lo,pin) if k in labels[i])
                for latest in (False,True):
                    packet=lag.open_tail(arch,tail,pin,k,lo,pin,latest)
                    args=(arch.p,auth,pin,root,k,lo,pin,latest)
                    assert lag.read(*args,packet)==(truth[-1:] if latest else truth)
                    lengths.append(len(packet))
                    if pin!=end or lo!=0 or k!=keys[0] or latest:
                        continue
                    def altered(tag,fn):
                        data=cbor2.loads(packet)
                        fn(data)
                        rejected(lag.read,*args,cbor2.dumps(data,canonical=True))
                        neg[tag]+=1
                    altered("omitted epoch",lambda d:d[5].pop())
                    altered("unopened normalized keys",lambda d:d[5][-1].__setitem__(2,None))
                    altered("wrong source forest",lambda d:d[5][-1].__setitem__(1,b""))
                    def other(d):
                        h=bytearray(d[5][-1][0]);h[-1]^=1;d[5][-1][0]=bytes(h)
                    altered("unrelated final chain",other)
                    claims+=1
    assert claims==1
    return dict(raw_size=end,stable_size=arch.state.size,source_epochs=auth.epochs,view_epochs=auth.start_epoch,
                original_queries=len(lengths),tail_weights=[b.weight for b in tail],median_bytes=median(lengths),
                max_bytes=max(lengths),inconsistent_responses_rejected=dict(neg))


def local():
    raw=[f"original record {i}".encode() for i in range(29)]
    rng=Random(390)
    names=[bytes([97+i]) for i in range(14)]
    labels=[rng.sample(names,rng.randrange(0,6)) for _ in raw]
    tree=Directory(TreeHash,True)
    for r in raw:
        tree.append_leaf(TreeHash.leaf(r))
    policy_id=sha256(b"local policy").digest()
    cuts=[1,6,7,13,21,29]
    count=0
    for anchor in range(len(cuts)):
        arch=service.Archive(9,policy_id,rng,raw_view=(tree,Records(0,raw)))
        view=None
        chain=fork.EMPTY_CHAIN
        tail=[]
        for e,(a,b) in enumerate(zip([0]+cuts,cuts),1):
            m,nodes=cm.make(policy_id,a,raw[a:b],labels[a:b])
            chain=fork.append(chain,m.statement())
            if e<=anchor:
                arch.ingest(m,nodes,m.statement(),stride=2)
                src=fork.source_journal(policy_id,b,e,chain)
                inner=b"CPLIVE01"+policy_id+bytes([9])+arch.state.encode()+pack(">I",e)
                view=b"CPVIEW01"+src+inner
            else:
                tail.append(lag.Block.from_rows(m,nodes))
        src=fork.source_journal(policy_id,len(raw),len(cuts),chain)
        auth=lag.anchors(src,view,policy_id,9)
        count+=query_set(arch,tail,tree,labels,auth,len(raw),cuts)["original_queries"]
    size=13
    stable=service.Archive(9,policy_id,rng,raw_view=(tree,Records(0,raw)))
    chain=fork.EMPTY_CHAIN
    blocks=[]
    view=None
    for e,(a,b) in enumerate(zip([0]+cuts,cuts),1):
        if b>size: break
        m,nodes=cm.make(policy_id,a,raw[a:b],labels[a:b])
        chain=fork.append(chain,m.statement())
        src=fork.source_journal(policy_id,b,e,chain)
        if b<=6:
            stable.ingest(m,nodes,m.statement(),stride=2)
            view=b"CPVIEW01"+src+b"CPLIVE01"+policy_id+bytes([9])+stable.state.encode()+pack(">I",e)
        else:
            blocks.append(lag.Block.from_rows(m,nodes))
    actual=lag.anchors(src,view,policy_id,9)
    by_row=dict(zip(raw,labels,strict=True))
    def project(xs):
        return [by_row[x] for x in xs]
    replayed=0
    for pin in range(1,len(raw)+1):
        for lo in sorted({0,min(size,pin),pin//2,pin}):
            for hi in sorted({lo,pin}):
                for key in (*names,b"missing."):
                    for latest in (False,True):
                        packet=lag.open_available(stable,blocks,size,pin,key,lo,hi,latest,project)
                        inp=(stable.p,actual,pin,tree.at(pin).root,key,lo,hi,latest)
                        got=lag.read_available(*inp,packet,project)
                        expected=tuple((i,raw[i]) for i in range(lo,hi) if key in labels[i])
                        assert got==(expected[-1:] if latest else expected)
                        if pin>size and lo==0 and hi==pin and not latest and key==names[0]:
                            damaged=cbor2.loads(packet)
                            damaged[2][0].pop()
                            rejected(lag.read_available,*inp,cbor2.dumps(damaged),project)
                        replayed+=1
    return dict(manifest_responses=count,combined_raw_responses=replayed)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    sub=p.add_subparsers(dest="action",required=True)
    sub.add_parser("local")
    run=sub.add_parser("certified")
    for f in ("verifier","corpus","reader","wasm","host","source_images","sources","view_images"):
        run.add_argument(f,type=Path)
    run.add_argument("--ct-log",choices=("argon","sabre"))
    run.add_argument("--cuts",type=int,nargs="+",required=True)
    run.add_argument("--mode",type=int,choices=(4,5,6,7,9),default=9)
    run.add_argument("--anchor",type=int,required=True)
    run.add_argument("--view-receipt",type=Path)
    run.add_argument("--stride",type=int)
    run.add_argument("--through",type=int)
    run.add_argument("--fork-anchor",action="store_true")
    a=p.parse_args()
    print(json.dumps(local() if a.action=="local" else exercise(a),indent=2))
