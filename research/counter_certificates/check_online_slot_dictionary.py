"""Verify the mutable slot transition from original source receipts and read saved real historical queries."""

import argparse
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import authenticated_slot_kernel as kernel
from check_shared_issuance_cover import reject
from check_shared_window_service import open128
from check_signed_projection import load
import checkpoint_manifest as manifest
from ct_cold_disclosure import TreeHash
from detached_graph_read import Trust
import external_prefix_caps as caps
import nested_postings as hist
import online_slot_dictionary as online
import shared_manifest_source as carry
from sparse_slot_belt import SlotBelt


def corrupt(data):
    assert data
    return data[:len(data)//2]+bytes([data[len(data)//2]^1])+data[len(data)//2+1:]


def kernel_checks():
    old=kernel.EMPTY
    store={}
    ref=SlotBelt(hist.join)
    total=dict(groups=0,pushes=0,pops=0,joins=0,reads=0,writes=0,wire=0)
    negative=0
    position=0
    for j in range(180):
        count=(1+(j*j)%49) if j%11 else 1
        g=hist.Group()
        for i in range(count):
            g.append(hist.Node.single(position,TreeHash.leaf(position.to_bytes(8,"big"))))
            position+=1+i%3
        source=g.root().ref
        writing=kernel.Access(archive=store)
        after=kernel.append(old,source,writing)
        wire=writing.finish()
        reading=kernel.Access(packet=wire)
        assert kernel.append(old,source,reading)==after
        reading.finish()
        assert ref.append((count-1).bit_length(),source)==after.root
        assert ref.virtual==after.virtual and ref.groups==after.groups
        if wire:
            reject(lambda:kernel.append(old,source,kernel.Access(packet=corrupt(wire))))
            reject(lambda:kernel.append(old,source,kernel.Access(packet=wire[:-1])))
            negative+=2
        writing.store()
        old=after
        total["groups"]+=1
        for key in ("pushes","pops","joins","reads","writes"):
            total[key]+=getattr(writing,key)
        total["wire"]+=len(wire)
    assert total["pops"]<=total["pushes"]<=2*total["groups"] and total["joins"]<=8*total["groups"]
    assert total["writes"]==2*total["pushes"] and total["reads"]<=total["pops"]+3*total["groups"]+3*total["pushes"]
    return dict(**total,negative=negative,stored_cells=len(store))


def audit_steps(source,archive):
    negative=0
    for i,wire in enumerate(archive.packets,1):
        prior,new=archive.checkpoints[i-1:i+1]
        obj=caps.decode(wire)
        reject(lambda:online.advance(source,replace(prior,scope=bytes(32)),wire))
        reject(lambda:online.advance(source,prior,wire,old_aux=bytes(32)))
        reject(lambda:online.advance(source,prior,wire,new_aux=bytes(32)))
        invalid=replace(new,view=replace(new.view,mapping=bytes(32)))
        reject(lambda:online.advance(source,prior,wire,expected=invalid))
        negative+=4
        for j in range(3,7):
            if obj[j]:
                bad=obj.copy()
                bad[j]=corrupt(obj[j])
                reject(lambda:online.advance(source,prior,caps.encode(bad)))
                negative+=1
        for j in (0,1):
            bad=obj.copy()
            bad[2]=obj[2].copy()
            bad[2][j]=obj[2][j][:-1] if obj[2][j] else b"x"
            reject(lambda:online.advance(source,prior,caps.encode(bad)))
            negative+=1
        extra=obj.copy()
        extra[5]+=bytes(1)
        reject(lambda:online.advance(source,prior,caps.encode(extra)))
        negative+=1
    return negative


def infrastructure(case,kind,base):
    graph=base/"horizon-projection-2026-11-21"/(case+"128")
    trust=Trust(*load(graph,"trust"))
    image=(graph.parent/("final-binary_issuances.id" if kind=="ordinary" else "final-registered_rows.id")).read_text().strip()
    return graph,trust,image,base/"ct-semantic-vm-2026-11-18/target/release/ct-semantic-host",base/"monotone-graph-2026-11-21/go-note/check"


def detached(case,kind,base,packet):
    """No raw corpus, original publisher, slot archive, map tip, or key metadata is loaded in this entry point."""
    graph,trust,image,host,notes=infrastructure(case,kind,base)
    wire=caps.decode(packet)
    assert type(wire) is list and len(wire)==7
    receipt,signed,normalized,steps,request,proof,expected=wire
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/"original.receipt"
        path.write_bytes(receipt)
        answer=online.cold_read(kind,trust,image,host,path,signed,notes,steps,request,proof,normalized=normalized)
        reject(lambda:online.cold_read(kind,trust,image,host,path,signed,notes,steps[:-1],request,proof,
                                       normalized=normalized))
    # expected is only a test oracle, separately checked against the pre-existing on-disk answer digest.
    qs=load(graph/("ordinary" if kind=="ordinary" else "group-packed"),"requests")
    assert request==qs[expected] and sha256(caps.encode(answer)).digest()==load(graph,"answers")[expected]
    return dict(query=expected,wire=len(packet),answers=len(answer),original_raw_positions=[p for p,_ in answer])


def cross(case,base,folder):
    common=None
    checked=0
    for kind in ("ordinary","grouped"):
        _,trust,image,host,notes=infrastructure(case,kind,base)
        for mode in ("issued","carry"):
            file=folder/(case+"-"+kind+"-"+mode+".cold")
            receipt,signed,normalized,steps,_,_,_=caps.decode(file.read_bytes())
            with TemporaryDirectory() as tmp:
                path=Path(tmp)/"original.receipt"
                path.write_bytes(receipt)
                source=online.Source.cold(kind,trust,image,host,path,signed,notes,normalized=normalized)
                chain=[online.genesis(source)]
                for wire in steps:
                    chain.append(online.advance(source,chain[-1],wire))
                assert chain[-1].view.epoch==source.epochs
                inputs=None if source.projection is not None else [caps.decode(w)[2] for w in steps]
                assert online.retained(source,inputs)==tuple(chain)
            if common is None:
                common=chain
            else:
                assert chain==common
            checked+=len(chain)
    return dict(case=case,compared_checkpoints=checked,authorities=4,terminal=common[-1].view.mapping.hex(),
                history=common[-1].history.hex())


def signed_case(case,kind,origin,out,*,full=False,base=Path("tmp")):
    d=open128(case,temporary=base)
    frames=carry.from_binary_job(d.trust,(d.graph/"ordinary/binary.input").read_bytes())
    file=d.receipts[kind] if origin=="issued" else base/"recursive-source-2026-11-20"/("source-"+case)/str(len(frames))/"source.receipt"
    normalized=None if origin=="issued" else carry.encode(frames)
    source=online.Source.cold(kind,d.trust,d.images[kind],d.host,file,d.signature,d.notes,normalized=normalized)
    archive=online.Publisher(source,d.catalogues[kind],d.tree,d.raw)
    updates=[]
    for m in frames:
        start,stop=m.base,m.base+m.count
        rebuilt,handles=manifest.make(d.trust.policy,start,d.raw[start:stop],d.labels[start:stop])
        assert rebuilt==m
        _,_,stats=archive.publish(m,handles)
        reject(lambda:archive.publish(m,handles))
        updates.append(stats)
    tip=online.replay(source,archive.packets,expected=archive.checkpoints[-1])
    source_parts=[caps.decode(w)[2] for w in archive.packets]
    locally=online.retained(source,source_parts if source.projection is None else None)
    assert tuple(archive.checkpoints)==locally
    assert online.retained(source,source_parts[:1],through=1)==locally[:2]
    reject(lambda:online.replay(source,archive.packets[:-1],through=source.epochs))
    reject(lambda:online.retained(source,source_parts[:-1]))
    bad=audit_steps(source,archive)
    requests=d.requests[kind]
    gold=load(d.graph,"answers")
    selected=(range(len(requests)) if full else sorted({0,len(requests)-1,*range(0,len(requests),max(1,len(requests)//144))}))
    # Select a nonempty older answer with a genuine posting body and a nontrivial historical issuance.
    candidate=next(j for j,q in enumerate(requests)
                   if 0<q[0]<tip.view.epoch and q[4]<q[5] and gold[j]!=sha256(caps.encode(())).digest())
    scalar=used=issued=raw_links=empty=latest=0
    pins=set()
    for j in selected:
        q=requests[j]
        proof=archive.prove(q)
        verified=online.read(source,tip,q,proof)
        assert sha256(caps.encode(verified)).digest()==gold[j]
        scalar+=len(proof)
        used+=len(verified)
        empty+=not verified
        latest+=q[6]
        pins.add(q[0])
        raw_links+=q[1]!=d.views["ordinary"][q[0]].size
        issued+=1
    q=requests[candidate]
    proof=archive.prove(q)
    earlier=archive.prove(q,through=q[0])
    assert online.read(source,archive.checkpoints[q[0]],q,earlier)==online.read(source,tip,q,proof)
    body=caps.decode(proof)
    for j in (1,2,3,4,5,6,7):
        bad_proof=body.copy()
        if type(body[j]) is bytes:
            bad_proof[j]=corrupt(body[j]) if body[j] else b"x"
        else:
            bad_proof[j]=body[j][:-1] if body[j] else [bytes(32)]
        reject(lambda:online.read(source,tip,q,caps.encode(bad_proof)))
        bad+=1
    for field in (2,7):
        changed=q.copy()
        changed[field]=bytes(32)
        reject(lambda:online.read(source,tip,changed,proof))
        bad+=1
    external=caps.encode([file.read_bytes(),d.signature,normalized,archive.packets,q,proof,candidate])
    name=case+"-"+kind+"-"+origin
    out.mkdir(parents=True,exist_ok=True)
    (out/(name+".cold")).write_bytes(external)
    independent=detached(case,kind,base,external)
    return dict(case=case,kind=kind,origin=origin,original_signed_size=source.verified[2],source_receipt=file.stat().st_size,
                normalized_bytes=len(normalized or b""),verified_queries=issued,original_issued_indices=sorted(pins),
                output_items=used,empty_answers=empty,latest_requests=latest,
                queries_with_nonissued_raw_prefix=raw_links,scalar_bytes=scalar,transitions=updates,
                retained_original_frames_wire=(sum(len(caps.encode(x)) for x in source_parts)
                                               if source.projection is None else 0),
                retained_checkpoints_crosschecked=len(locally),
                selected_query_proof_bytes=len(proof),selected_request_bytes=len(caps.encode(q)),
                verified_negative=bad,checkpoints=[dict(i=s.view.epoch,raw=s.view.raw.hex(),map=s.view.mapping.hex(),
                                                      history=s.history.hex()) for s in archive.checkpoints],
                separate_cold=independent,stored_cells=len(archive.cells),retained_posting_roots=len(archive.postings))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("kernel","sabre","go","detached","cross"))
    parser.add_argument("--kind",choices=("ordinary","grouped"),default="ordinary")
    parser.add_argument("--origin",choices=("issued","carry"),default="issued")
    parser.add_argument("--case",choices=("sabre","go"))
    parser.add_argument("--full",action="store_true")
    parser.add_argument("--out",type=Path,default=Path("tmp/shared-window-source-2026-11-22"))
    args=parser.parse_args()
    if args.action=="kernel":
        info=kernel_checks()
    elif args.action=="cross":
        info=cross(args.case,Path("tmp"),args.out)
    elif args.action=="detached":
        info=detached(args.case,args.kind,Path("tmp"),(args.out/(args.case+"-"+args.kind+"-"+args.origin+".cold")).read_bytes())
    else:
        info=signed_case(args.action,args.kind,args.origin,args.out,full=args.full)
    print(json.dumps(info,sort_keys=True))
