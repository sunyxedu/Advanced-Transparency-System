"""Build, prove and cold-check the mutable slot prefix derived from real Sabre or Go cumulative source claims."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from random import Random
from statistics import median
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from check_shared_issuance_cover import reject
from check_online_slot_dictionary import infrastructure
from check_shared_window_service import open128
from check_signed_projection import load
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import online_slot_anchor as anchor
import online_slot_dictionary as online
import shared_manifest_source as source
import checkpoint_manifest as manifest


def material(case,cut,folder,root):
    d=open128(case,temporary=root)
    frames=source.from_binary_job(d.trust,(d.graph/"ordinary/binary.input").read_bytes())
    assert 0<cut<len(frames)
    current=online.Source("ordinary",d.sources["ordinary"])
    texts=[current.frame_proof(i,d.catalogues["ordinary"],m) for i,m in enumerate(frames[:cut],1)]
    tip=online.retained(current,texts,through=cut)[-1]
    original=root/"recursive-source-2026-11-20"/("source-"+case)/str(cut)/"source.receipt"
    before=verified_journal(d.host,d.trust.raw_image.hex(),original)
    assert before==b"CPCARRY1"+d.trust.policy+tip.view.size.to_bytes(8,"big")+cut.to_bytes(4,"big")+tip.view.chain
    kinds=("ordinary","grouped")
    claims=[(bytes.fromhex(d.images[k]),verified_journal(d.host,d.images[k],d.receipts[k])) for k in kinds]
    data,expected=anchor.job(d.trust,frames[:cut],tip,claims)
    local=folder/case/str(cut)
    local.mkdir(parents=True,exist_ok=True)
    (local/"input").write_bytes(data)
    (local/"expected").write_bytes(expected)
    return d,local,tip,claims,[*(d.receipts[k] for k in kinds),original],expected


def run(action,case,cut,folder,root):
    d,dest,tip,claims,assumptions,expected=material(case,cut,folder,root)
    host=d.host
    program=folder/"online_slot_checkpoint.bin"
    image=(folder/"online_slot_checkpoint.id").read_text().strip()
    env=os.environ.copy()
    env.pop("RISC0_DEV_MODE",None)
    env["RISC0_SERVER_PATH"]=str((root/"ct-semantic-vm-2026-11-18/sdk/r0vm").resolve())
    if action in ("execute","prove"):
        start=perf_counter_ns()
        with (dest/"execute.log").open("w") as out:
            subprocess.run([host,"execute",program,dest/"input",dest/"executed",*assumptions],env=env,
                           check=True,stdout=out,stderr=out)
        assert (dest/"executed").read_bytes()==expected
        (dest/"execute-seconds").write_text(str((perf_counter_ns()-start)/1e9))
    if action=="prove":
        start=perf_counter_ns()
        with (dest/"prove.log").open("w") as out:
            subprocess.run([host,"prove",program,dest/"input",dest/"receipt","succinct",*assumptions],env=env,
                           check=True,stdout=out,stderr=out)
        (dest/"prove-seconds").write_text(str((perf_counter_ns()-start)/1e9))
    result=dict(case=case,cut=cut,size=tip.view.size,raw=tip.view.raw.hex(),chain=tip.view.chain.hex(),
                mapping=tip.view.mapping.hex(),history=tip.history.hex(),image=image,
                private_input=(dest/"input").stat().st_size,journal=len(expected),
                original_assumption_bytes=[p.stat().st_size for p in assumptions])
    if action!="execute":
        assert verified_journal(host,image,dest/"receipt")==expected
        result.update(receipt_bytes=(dest/"receipt").stat().st_size,
                      receipt_sha256=sha256((dest/"receipt").read_bytes()).hexdigest())
    return result


def prices(value):
    wire,reported=anchor.pack_delivery(value)
    assert anchor.unpack_delivery(wire)==caps.decode(caps.encode(value))
    return reported


def detached(case,kind,cut,folder,root):
    graph,trust,prior_image,host,notes=infrastructure(case,kind,root)
    local=folder/case/str(cut)
    outer=(folder/"online_slot_checkpoint.id").read_text().strip()
    gold=load(graph,"answers")
    requests=load(graph/("ordinary" if kind=="ordinary" else "group-packed"),"requests")
    out={}
    for name in ("before","at","after"):
        index,wire=caps.decode((local/(kind+"-"+name+".cold")).read_bytes())
        query=requests[index]
        answer=anchor.cold(kind,trust,outer,prior_image,host,notes,query,wire)
        assert sha256(caps.encode(answer)).digest()==gold[index]
        out[name]=(index,len(wire),len(answer))
    return out


def parity(folder):
    """Native testing of the guest's actual Rust modules. No VM/source receipt is generated for the fixture."""
    import authenticated_slot_kernel as kernel
    from ct_cold_disclosure import TreeHash
    import nested_postings as posting
    import single_posting_merkle as pat
    from sparse_slot_belt import SlotBelt
    scope=sha256(b"online slot cross-language kernel").digest()
    test=bytearray(scope)
    expected=bytearray()
    directory=pat.Directory()
    keys,db,types={},{},{}
    position=joins=rank=0
    for i in range(320):
        key=0 if i%4 else [1,1<<127,1<<253,1<<255,2,(1<<255)+1][i//4%6]
        count=1 if i%11==0 else 1+(i*i)%49
        g=posting.Group()
        for j in range(count):
            g.append(posting.Node.single(position,TreeHash.leaf(position.to_bytes(8,"big"))))
            position+=1+j%2
        ref=g.root().ref
        test.extend(key.to_bytes(32,"big")+ref.encode())
        access=kernel.Access(archive=db,disclose=False)
        updated=kernel.append(keys.get(key,kernel.EMPTY),ref,access)
        access.store()
        keys[key]=updated
        control=types.setdefault(key,SlotBelt(posting.join))
        assert control.append((count-1).bit_length(),ref)==updated.root
        rank=max(rank,control.bag.rank)
        joins+=access.joins
        head=updated.head(scope,key)
        expected.extend(pat.leaf(key,head).digest)
        directory.put(key,head)
        expected.extend(directory.root)
    assert rank>=1
    src=Path(__file__).resolve().parent/"ct_semantic_vm/diagnostics/slot_checkpoint_core.rs"
    with TemporaryDirectory() as tmp:
        job=Path(tmp)/"Cargo.toml"
        job.write_text('[package]\nname="slot-anchor-parity"\nversion="0.1.0"\nedition="2021"\n'+
                       '[dependencies]\nsha2="0.10.9"\n[[bin]]\nname="slot-anchor-parity"\npath='+json.dumps(str(src))+'\n')
        proc=subprocess.run(["cargo","run","--quiet","--release","--offline","--manifest-path",job,
                             "--target-dir",folder/"parity-target"],check=True,input=bytes(test),capture_output=True)
    assert proc.stdout==expected
    return dict(groups=320,distinct_keys=len(keys),compared_native_hashes=len(expected)//32,max_skew_rank=rank,
                expected_pairwise_joins=joins,input_sha256=sha256(test).hexdigest(),
                rust_output_sha256=sha256(proc.stdout).hexdigest())


def service(case,cut,folder,root):
    d,dest,pinned,claims,assumptions,expected=material(case,cut,folder,root)
    outer=(folder/"online_slot_checkpoint.id").read_text().strip()
    file=dest/"receipt"
    assert verified_journal(d.host,outer,file)==expected
    reject(lambda:verified_journal(d.host,d.trust.raw_image.hex(),file))
    with TemporaryDirectory() as tmp:
        changed=Path(tmp)/"altered.receipt"
        damaged=bytearray(file.read_bytes())
        damaged[len(damaged)//2]^=1
        changed.write_bytes(damaged)
        reject(lambda:verified_journal(d.host,outer,changed))
    data=bytearray((dest/"input").read_bytes())
    data[-1]^=1
    (dest/"different-group.input").write_bytes(data)
    env=os.environ.copy()
    env.pop("RISC0_DEV_MODE",None)
    env["RISC0_SERVER_PATH"]=str((root/"ct-semantic-vm-2026-11-18/sdk/r0vm").resolve())
    with (dest/"different-group.log").open("w") as out:
        invalid=subprocess.run([d.host,"execute",folder/"online_slot_checkpoint.bin",dest/"different-group.input",
                                dest/"different-group.executed",*assumptions],env=env,stdout=out,stderr=out)
    assert invalid.returncode!=0 and "no receipt found to resolve assumption" in (dest/"different-group.log").read_text()
    frames=source.from_binary_job(d.trust,(d.graph/"ordinary/binary.input").read_bytes())
    normal=source.encode(frames)
    bare=root/"recursive-source-2026-11-20"/("source-"+case)/str(len(frames))/"source.receipt"
    gold=load(d.graph,"answers")
    kinds=("ordinary","grouped")
    empty=sha256(caps.encode(())).digest()
    report={}
    for i,kind in enumerate(kinds):
        native=online.Source(kind,d.sources[kind])
        archive=online.Publisher(native,d.catalogues[kind],d.tree,d.raw)
        for m in frames:
            end=m.base+m.count
            truth,handles=manifest.make(d.trust.policy,m.base,d.raw[m.base:end],d.labels[m.base:end])
            assert truth==m
            archive.publish(m,handles)
        prior=claims[i][1]
        path=d.catalogues[kind].prove((cut,))
        tail=archive.packets[cut:]
        a=anchor.verify(kind,d.trust,outer,d.images[kind],d.host,file,prior,d.signature,path,d.notes)
        assert a.tip==pinned==archive.checkpoints[cut]
        tip=anchor.finish(a,tail)
        assert tip==archive.checkpoints[-1] and tip==online.replay(native,archive.packets)
        reject(lambda:anchor.finish(a,tail[:-1]))
        reject(lambda:anchor.finish(a,archive.packets[cut-1:]))
        reject(lambda:anchor.verify(kind,d.trust,outer,d.images[kind],d.host,file,prior[:-1],d.signature,path,d.notes))
        reject(lambda:anchor.verify(kind,d.trust,outer,d.images[kind],d.host,file,prior,d.signature,path[:-1],d.notes))
        all_frames=[caps.decode(w)[2] for w in archive.packets]
        assert online.retained(native,all_frames)[-1]==tip
        carried=online.Source.cold(kind,d.trust,d.images[kind],d.host,bare,d.signature,d.notes,normalized=normal)
        assert online.retained(carried)[-1]==tip
        qs=d.requests[kind]
        choices={name:next(j for j,q in enumerate(qs) if predicate(q) and gold[j]!=empty)
                 for name,predicate in (("before",lambda q:0<q[0]<cut),("at",lambda q:q[0]==cut),
                                        ("after",lambda q:q[0]>cut))}
        tests=hits=earlier=later=unissued=0
        comparisons={}
        for j,q in enumerate(qs):
            proof=archive.prove(q)
            answer=online.read(a.original,tip,q,proof)
            assert sha256(caps.encode(answer)).digest()==gold[j]
            tests+=1
            hits+=len(answer)
            earlier+=q[0]<=cut
            later+=q[0]>cut
            unissued+=q[1]!=d.views["ordinary"][q[0]].size
            if j not in choices.values():
                continue
            label=next(k for k,v in choices.items() if j==v)
            at_anchor=None
            if q[0]<=cut:
                older=archive.prove(q,through=cut)
                assert online.read(a.original,a.tip,q,older)==answer
                at_anchor=len(older)
            small=anchor.compact_prior(kind,d.sources[kind],d.signature,q)
            assert anchor.expand_prior(kind,d.trust,small,d.signature,q)==prior
            sealed=[b"OSresum1",file.read_bytes(),small,d.signature,None,tail,proof]
            original=[b"OSgen001",d.receipts[kind].read_bytes(),d.signature,archive.packets,proof]
            local=[b"OSlocal1",d.receipts[kind].read_bytes(),d.signature,all_frames,proof]
            carried_proof=caps.decode(proof)
            carried_proof[1]=b""
            carried_proof=caps.encode(carried_proof)
            raw=[b"OSlocal2",bare.read_bytes(),d.signature,normal,carried_proof]
            wire,_=anchor.pack_delivery(sealed)
            assert anchor.cold(kind,d.trust,outer,d.images[kind],d.host,d.notes,q,wire)==answer
            assert online.cold_read(kind,d.trust,d.images[kind],d.host,d.receipts[kind],d.signature,d.notes,
                                    archive.packets,q,proof)==answer
            assert online.read(carried,tip,q,carried_proof)==answer
            forged=sealed.copy()
            forged[2]=small[:-1]
            reject(lambda:anchor.cold(kind,d.trust,outer,d.images[kind],d.host,d.notes,q,caps.encode(forged)))
            (dest/(kind+"-"+label+".cold")).write_bytes(caps.encode([j,wire]))
            if label=="after":
                (dest/(kind+"-after.controls")).write_bytes(caps.encode(
                    [anchor.pack_delivery(v)[0] for v in (original,local,raw)]))
            comparisons[label]=dict(query_index=j,issuance=q[0],held_size=q[1],response_items=len(answer),
                   output_bytes=sum(len(data) for _,data in answer),compact_authority=len(small),query_evidence=len(proof),
                   direct_query_evidence_at_anchor=at_anchor,
                   sealed=prices(sealed),genesis_proof=prices(original),genesis_retained_issuer=prices(local),
                   genesis_retained_carry=prices(raw))
        report[kind]=dict(verified_queries=tests,output_items=hits,at_or_before_anchor=earlier,after_anchor=later,
                          unissued_raw_pins=unissued,tail_frames=len(tail),verified_from_genesis_frames=len(archive.packets),
                          omitted_prefix_bytes=sum(map(len,archive.packets[:cut])),tail_bytes=sum(map(len,tail)),
                          checked_tip=tip.view.mapping.hex(),checked_history=tip.history.hex(),samples=comparisons)
    return dict(case=case,cut=cut,actual_signed_size=d.sources["ordinary"][2],actual_signed_root=d.sources["ordinary"][3].hex(),
                image=outer,guest_binary_sha256=sha256((folder/"online_slot_checkpoint.bin").read_bytes()).hexdigest(),
                input_sha256=sha256((dest/"input").read_bytes()).hexdigest(),journal_sha256=sha256(expected).hexdigest(),
                receipt_sha256=sha256(file.read_bytes()).hexdigest(),receipt_bytes=file.stat().st_size,
                assumption_sha256=[sha256(p.read_bytes()).hexdigest() for p in assumptions],
                proving_seconds=float((dest/"prove-seconds").read_text()),execution_seconds=float((dest/"execute-seconds").read_text()),
                proof_stats=(dest/"prove.log").read_text().strip(),wrong_group_rejected=invalid.returncode,
                corrupt_seal_rejected=True,wrong_image_rejected=True,kinds=report)


def timing(case,kind,cut,folder,root,repeat):
    graph,trust,image,host,notes=infrastructure(case,kind,root)
    dest=folder/case/str(cut)
    outer=(folder/"online_slot_checkpoint.id").read_text().strip()
    j,sealed=caps.decode((dest/(kind+"-after.cold")).read_bytes())
    others=caps.decode((dest/(kind+"-after.controls")).read_bytes())
    query=load(graph/("ordinary" if kind=="ordinary" else "group-packed"),"requests")[j]
    golden=load(graph,"answers")[j]
    packets=dict(zip(("sealed","genesis_proof","retained_issuer","retained_carry"),[sealed,*others],strict=True))
    def one(mode):
        wire=packets[mode]
        if mode=="sealed":
            return anchor.cold(kind,trust,outer,image,host,notes,query,wire)
        record=anchor.unpack_delivery(wire)
        with TemporaryDirectory() as tmp:
            receipt=Path(tmp)/"original.receipt"
            receipt.write_bytes(record[1])
            if mode=="genesis_proof":
                return online.cold_read(kind,trust,image,host,receipt,record[2],notes,record[3],query,record[4])
            normal=record[3] if mode=="retained_carry" else None
            original=online.Source.cold(kind,trust,image,host,receipt,record[2],notes,normalized=normal)
            tip=online.retained(original,None if normal is not None else record[3])[-1]
            return online.read(original,tip,query,record[4])
    rng=Random(171245)
    elapsed={k:[] for k in packets}
    for _ in range(repeat):
        order=list(packets)
        rng.shuffle(order)
        for key in order:
            start=perf_counter_ns()
            answer=one(key)
            elapsed[key].append(perf_counter_ns()-start)
            assert sha256(caps.encode(answer)).digest()==golden
    return dict(case=case,kind=kind,query=j,logical_cold_repeats=repeat,warm_os_cache=True,
                ns=elapsed,median_ms={k:median(v)/1e6 for k,v in elapsed.items()})


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("execute","prove","check","service","detached","parity","timing"))
    parser.add_argument("case",choices=("sabre","go"))
    parser.add_argument("--cut",type=int,default=2)
    parser.add_argument("--folder",type=Path,default=Path("tmp/online-slot-anchor-2026-11-22"))
    parser.add_argument("--root",type=Path,default=Path("tmp"))
    parser.add_argument("--kind",choices=("ordinary","grouped"),default="ordinary")
    parser.add_argument("--repeat",type=int,default=9)
    args=parser.parse_args()
    if args.action=="timing":
        assert args.repeat>=1
        result=timing(args.case,args.kind,args.cut,args.folder,args.root,args.repeat)
    elif args.action=="parity":
        result=parity(args.folder)
    elif args.action=="service":
        result=service(args.case,args.cut,args.folder,args.root)
    elif args.action=="detached":
        result=detached(args.case,args.kind,args.cut,args.folder,args.root)
    else:
        result=run(args.action,args.case,args.cut,args.folder,args.root)
    print(json.dumps(result,sort_keys=True))
