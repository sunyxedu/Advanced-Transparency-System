"""Verify original tree catalogues, their acquisition costs and matched batched historical reads."""

import argparse
from bisect import bisect_left
from collections import defaultdict
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import block_catalogue as routed
from check_ct_certified_service import policy
from check_shared_window_service import open128, workloads, wanted
import checkpoint_manifest as manifest
import checkpoint_service as service
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
import external_prefix_caps as caps
import external_vm_prefix as vm
import fork_checkpoint as fork
from monotone_graph import Reader
from packed_digit_runs import require
import rank_envelope_batch as rank
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path
import rfc_source_batch as rfc
import scoped_vm_service as replay
import shared_issuance_cover as issuer
import shared_window_codec as codec
import shared_window_service as sessions
import shared_window_tree_source as cats


def grouped_jobs(requests):
    jobs=defaultdict(list)
    pins={}
    for _,n,h,k,lo,hi,latest,_ in requests:
        require(pins.setdefault(n,h)==h,"different old raw pin")
        jobs[k].append((n,lo,hi,latest))
    return dict(jobs),pins


def table(packet, keys, n):
    reader=Reader(packet)
    require(reader.take(8)==b"RBjoint1","wrong original rank answer")
    positions={}
    for k in keys:
        count=reader.number(4)
        require(count<=n and count<=(len(packet)-reader.at)//8,"oversized rank claims")
        positions[k]=tuple(reader.number(8) for _ in range(count))
    raw={p:reader.take(reader.number(4)) for p in sorted({p for seq in positions.values() for p in seq})}
    return positions,raw


def needed_frames(frames, jobs, claimed, pins):
    demand={k:rank.Demand(q,claimed[k],pins).windows for k,q in jobs.items()}
    return [[k for k in sorted(jobs) if demand[k].count(base,base+count)] for base,count in frames]


def data_frames(kind,policy_id,tree,raw,labels,ends):
    result, manifests, raw_groups=[],[],[]
    base=0
    for n in ends:
        m,nodes=manifest.make(policy_id,base,raw[base:n],labels[base:n],tree_catalogue=kind=="source-v2")
        names=sorted({k for group in labels[base:n] for k in group})
        tab=cats.Catalogue(kind,base,n-base,[(k,node) for k,(_,node) in zip(names,nodes,strict=True)])
        if kind=="source-v2":
            require(tab.root==m.statement()[-32:],"wrong v2 catalogue geometry")
        raw_groups.append(nodes)
        result.append(tab)
        manifests.append(m)
        base=n
    return result,manifests,raw_groups


def query_packet(kind, groups, tree, rows, q, expected):
    jobs,pins=grouped_jobs(q)
    keys=sorted(jobs)
    positions={k:set() for k in keys}
    for request,answer in zip(q,expected,strict=True):
        positions[request[3]].update(p for p,_ in answer)
    claimed={k:tuple(sorted(p)) for k,p in positions.items()}
    payloads={p:rows[p] for values in claimed.values() for p in values}
    n=groups[-1].base+groups[-1].count
    pins[n]=tree.at(n).root
    frames=[(g.base,g.count) for g in groups]
    selected=needed_frames(frames,jobs,claimed,pins)
    sources,forest=[],{k:[] for k in keys}
    for g,req_keys in zip(groups,selected,strict=True):
        sources.append(g.prove(req_keys,claimed,payloads))
        for k in req_keys:
            node=g.nodes.get(cats.by_name(kind,k))
            if node is not None:
                forest[k].append(node)
    packet,stats=rank.encode(tree.at(n),forest,jobs,claimed,pins,rows)
    return [b"SWtree01",sources,packet],selected,stats


def answer(kind, trusted, tree_size, tree_root, q, packet):
    jobs,pins=grouped_jobs(q)
    require(pins.setdefault(tree_size,tree_root)==tree_root,"different supplied final raw pin")
    keys=sorted(jobs)
    require(type(packet) is list and len(packet)==3 and packet[0]==b"SWtree01" and type(packet[1]) is list
            and len(packet[1])==len(trusted) and type(packet[2]) is bytes,"invalid per-frame source evidence")
    claimed,payloads=table(packet[2],keys,tree_size)
    need=needed_frames([(a,b) for a,b,_,_ in trusted],jobs,claimed,pins)
    forest={k:[] for k in keys}
    for (base,count,distinct,sealed),requested,proof in zip(trusted,need,packet[1],strict=True):
        if not requested:
            require(proof is None,"extra unused source-frame opening")
            continue
        values=cats.read(kind,base,count,distinct,sealed,requested,claimed,payloads,proof)
        for k,ref in values.items():
            forest[k].append(ref)
    output,stats=rank.read(tree_size,forest,jobs,pins,packet[2])
    return [output[k,n,lo,hi,last] for _,n,_,k,lo,hi,last,_ in q],stats


def root_context_v2(case, output):
    base=Path("tmp/packed-word-trace-2026-11-21")
    vm_dir=Path("tmp/ct-semantic-vm-2026-11-18")
    bin_dir=base/"v2-images"
    frames=base/("v2-frames-"+case)
    rv_host=Path("tmp/scoped-vm-source-2026-11-22/rv/scoped_prefix_vm")
    profiles, binary={},{}
    for role,file in (("source","policy.bin"),("directory","checkpoint_portable.bin")):
        binary[role]=bin_dir/file
        profiles[role]=vm.Profile.prepare(rv_host,binary[role],output/(role+".abi"))
        require(profiles[role].proof_image.hex()==(bin_dir/(role+".id")).read_text().strip(),"different true V2 VM image")
    budget=17 if case=="counter" else 19
    corpus_name="go" if case=="go" else "sabre"
    original=open128(corpus_name)
    wasm=Path("tmp/full-vm-prefix-2026-11-21/counter.wasm") if case=="counter" else original.wasm
    policy_id=sha256(wasm.read_bytes()).digest()
    with ExitStack() as stack:
        runners={role:stack.enter_context(replay.framed_checker([rv_host,"scope-genesis",image,str(budget),
                                                                 "pause" if role=="source" else "halt"]))
                 for role,image in binary.items()}
        def execute(role,stem,pre):
            data, journal=stem.with_suffix(".input").read_bytes(),stem.with_suffix(".journal").read_bytes()
            stmt=runners[role](data)
            p=profiles[role]
            require(stmt["pre"]==pre.hex() and stmt["profile"]==p.abi.hex() and stmt["image"]==p.proof_image.hex()
                    and stmt["before"]==replay.ZERO_PORT and stmt["input_size"]==len(data)
                    and stmt["after"]["offset"]==len(data) and stmt["output"]==vm.output_digest(journal).hex()
                    and stmt["exit"]==("pause" if role=="source" else "halt"),"different authenticated V2 execution")
            return replay.Frame(stmt,journal,dict(guest_cycles=stmt["cycles"],paging=stmt["paging"],
                                                disclosure=16+len(data)+len(journal)))
        boot=execute("source",frames/"boot",profiles["source"].root)
        loaded=replay.boot_claim(profiles["source"],policy_id,boot)
        rel=vm.Relation(original.trust.origin.encode(),policy_id,9,profiles["source"],profiles["directory"],budget,
                        boot=loaded,original_cuts=[1,3,8],tree_catalogue=True)
        states=[rel.empty]
        journals,costs,labels=[],{"boot":boot.costs},[]
        with policy(vm_dir/"reader-policy",wasm,policy_id) as mapper:
            for i,n in enumerate((1,3,8)):
                old=states[-1]
                src=execute("source",frames/str(i)/"source",old.continuation)
                dst=execute("directory",frames/str(i)/"directory",profiles["directory"].root)
                states.append(replay.apply_release(rel,old,src,dst,n))
                labels.extend(mapper(original.raw[old.size:n]))
                journals.append(src.journal)
                costs["source"+str(i)]=src.costs
                costs["directory"+str(i)]=dst.costs
    signed=[]
    for v in states[1:]:
        sig=list(original.signature)
        sig[3]=consistency_path(original.tree.at(sig[1]),v.size)
        external=signed_link(original.trust.origin,sig,v,original.notes)
        signed.append(len(caps.encode(sig)))
    group,manifests,_=data_frames("source-v2",policy_id,original.tree,original.raw,labels,[1,3,8])
    native=[]
    for m,j,v in zip(manifests,journals,states[1:],strict=True):
        require(m.statement()==j and j[:8]==b"CPSRC002","different computed v2 journal")
        table_count=int.from_bytes(j[56:60],"big")
        native.append((int.from_bytes(j[40:48],"big"),int.from_bytes(j[48:56],"big"),table_count,j[-32:]))
        require(v.raw==original.tree.at(m.base+m.count).root,"different original authenticated raw cut")
    return original,group,native,states,labels,dict(inputs=costs,signed_links=signed,signed_size=external[0],
                source_program=profiles["source"].proof_image.hex(),directory_program=profiles["directory"].proof_image.hex(),
                source_authority="full RV replay from public images, including boot and every original release")


def frame_queries(states, raw,labels,tree):
    keys=sorted({k for names in labels for k in names})+[b"missing-tree-catalogue.example."]
    result=[]
    for i,v in enumerate(states):
        state=v.logical
        for n in range(state.size+1):
            for lo,hi in sorted({(0,n),(n//2,n),(n//3,2*n//3),(n,n)}):
                for k in keys:
                    for latest in (False,True):
                        result.append([i,n,tree.at(n).root,k,lo,hi,latest,state.mapping])
    return result


def v2(case,out):
    data,groups,native,states,labels,cost=root_context_v2(case,out)
    qs=frame_queries(states,data.raw,labels,data.tree)
    oracle=SimpleNamespace(labels=labels,raw=data.raw)
    positives=[q for q,answer in zip(qs,wanted(oracle,qs),strict=True) if answer and q[6]]
    gap=[len(states)-1,8,states[-1].raw,b"missing-tree-catalogue.example.",3,8,False,states[-1].mapping]
    workloads={"one-positive":[positives[-1]],"absent":[gap],"sparse":qs[::max(1,len(qs)//11)],"dense":qs}
    result={}
    for name,q in workloads.items():
        for i,p,h,k,lo,hi,l,m in q:
            require(m==states[i].mapping and hi<=p<=states[i].size and states[i].raw==data.tree.at(states[i].size).root,
                    "different actual V2 auxiliary issuance")
        expected=wanted(oracle,q)
        packet,need,gen=query_packet("source-v2",groups,data.tree,data.raw,q,expected)
        wire,prices=codec.encode(packet)
        got,info=answer("source-v2",native,8,states[-1].raw,q,codec.decode(wire))
        require(got==expected,"different original V2 key window")
        (out/(name+".packet")).write_bytes(wire)
        result[name]=dict(queries=len(q),keys=len({r[3] for r in q}),queried_groups=list(map(len,need)),
                         wire=len(wire),transport=prices,source_tree_bytes=len(caps.encode(packet[1])),
                         explicit_name_rows=sum(len(v[0]) for v in packet[1] if type(v) is list),
                         explicit_name_siblings=sum(len(v[1])//32 for v in packet[1] if type(v) is list),
                         cold_including_full_replay=len(wire)+sum(v["disclosure"] for v in cost["inputs"].values())
                                                    +sum(cost["signed_links"]),rank=info)
    return dict(source=cost,results=result)


def malformed():
    names=[b"aa",b"cc",b"ee",b"gg",b"jj",b"mm",b"zz"]
    rows=[bytes([i])*30 for i in range(len(names))]
    m, group=manifest.make(bytes(32),0,rows,[[v] for v in names],tree_catalogue=True)
    tree=cats.Catalogue("source-v2",0,len(rows),list(zip(names,[n for _,n in group],strict=True)))
    cut=tree.tree.at(len(names))
    def ev(indices):
        outside=[]
        from ct_cold_disclosure import visit
        visit(len(names),[(i,i+1) for i in indices],lambda a,w:outside.append(cut.subroot(a,w)),
              lambda _:None,lambda *_:None)
        return [[[i,names[i],cats.compact_ref(tree.nodes[names[i]].ref)] for i in indices],b"".join(outside)]
    q=[b"cd"]
    assert cats.read("source-v2",0,7,7,tree.root,q,{}, {},ev([1,2])) == {}
    failed=[]
    def reject(label,query,proof):
        try:
            cats.read("source-v2",0,7,7,tree.root,query,{}, {},proof)
        except ValueError:
            failed.append(label)
        else:
            raise AssertionError("invalid revealed ranks accepted: "+label)
    reject("true-nonadjacent-neighbors",q,ev([0,3]))
    reject("true-interior-leaf-as-lower-sentinel",[b"a"],ev([3]))
    reject("true-interior-leaf-as-upper-sentinel",[b"zzz"],ev([3]))
    bad=ev([1,2]);bad[0][1][1]=b"ef"
    reject("wrong-name-preimage",q,bad)
    bad=ev([1,2]);bad[1]+=bytes(32)
    reject("trailing-authentication",q,bad)
    reject("missing-positive-group",[b"ee"],ev([1,3]))
    reject("incomplete-implicit-source",q,0)
    return failed


def active_runs(selected):
    runs=[]
    for i,row in enumerate(selected):
        if row:
            if runs and runs[-1][1]==i:
                runs[-1]=(runs[-1][0],i+1)
            else:
                runs.append((i,i+1))
    return runs


def verify_view_derivation(control,source,journal):
    p,end,_,_=source
    n,h,chain=(end.state.size,end.state.raw,end.vm) if control=="ordinary" else (
        end.cut.size,end.cut.raw,end.cut.continuation)
    require(journal[:92] == b"CPVIEW01"+fork.source_journal(p.policy,n,end.index,chain)
            and len(journal)==209 and journal[92:141]==b"CPCAT001"+p.policy+b"\x0b"+n.to_bytes(8,"big")
            and int.from_bytes(journal[-4:],"big")==end.index,
            "the independently verified catalogue does not match the authenticated original source")
    return n,h,journal[141:173],journal[173:205]


def routed_read(kind,source,side,q,packet):
    require(type(packet) is list and len(packet)==5 and packet[0]==b"SWrout01","missing routed frame catalogue")
    n,raw,raw_stack,root=verify_view_derivation(kind,source,side)
    native_views=issuer.verify(source,list(range(source[1].index+1)),packet[1])
    sessions.checked_requests(kind,q,source,native_views)
    sizes=[sessions.release(kind,native_views[i])[0] for i in range(len(native_views))]
    frames=[(a,b-a) for a,b in zip(sizes,sizes[1:])]
    peaks=(raw,) if n and n.bit_count()==1 else tuple(packet[2])
    if n.bit_count()==1:
        require(not packet[2],"redundant raw peak disclosure")
    require(routed.original_root(n,raw_stack,peaks)==raw,"the derived index used a different native original root")
    jobs,pins=grouped_jobs(q)
    require(pins.setdefault(n,raw)==raw,"different final raw pin")
    claimed,_=table(packet[4][2],sorted(jobs),n)
    required=needed_frames(frames,jobs,claimed,pins)
    runs=active_runs(required)
    require(type(packet[3]) is list and len(runs)==len(packet[3]),"missing original source epoch span")
    metadata=[(a,b,None,None) for a,b in frames]
    for (start,stop),body in zip(runs,packet[3],strict=True):
        require(type(body) is list and len(body)==2 and type(body[0]) is list and len(body[0])==stop-start,
                "wrong routed source block count")
        records=[routed.Record.decode(item) for item in body[0]]
        routed.read_range(len(frames),root,start,records,body[1])
        for i,record in enumerate(records,start):
            require((record.epoch,record.base,record.count)==(i+1,*frames[i]),"incorrect signed source span")
            metadata[i]=(record.base,record.count,record.keys,record.mapping)
    return answer("routed-v1",metadata,n,raw,q,packet[4])


def routed_source(out):
    data=open128("sabre")
    original=Path("tmp/recursive-source-2026-11-20")
    receipt=original/"catalogue-sabre128/catalogue.receipt"
    image=(original/"catalogue/view.id").read_text().strip()
    journal=verified_journal(data.host,image,receipt)
    ends=[s.size for s in data.views["ordinary"][1:]]
    groups,manifests,nodes=data_frames("routed-v1",data.trust.policy,data.tree,data.raw,data.labels,ends)
    archive=routed.Catalogue(data.trust.policy)
    for g,m,rows in zip(groups,manifests,nodes,strict=True):
        archive.append(m,rows)
        require(archive.records[-1].mapping==g.root,"different native per-block routed map")
    require(archive.journal()==journal[92:],"different native catalogue endpoint from the genuine receipt")
    costs={}
    samples=workloads(data,"sabre")
    for kind in ("ordinary","grouped"):
        source=data.sources[kind]
        size,root,raw_stack,cat_root=verify_view_derivation(kind,source,journal)
        require((size,root,cat_root)==(128,data.tree.at(128).root,archive.root),"different actual original roots")
        levels=list(range(len(ends)+1))
        catalog=data.catalogues[kind].prove(levels)
        context=caps.encode([data.receipts[kind].read_bytes(),data.signature,receipt.read_bytes()])
        (out/(kind+".source")).write_bytes(context)
        combined=caps.decode(context)
        cold_source=sessions.original_source(kind,data.trust,data.images[kind],data.host,data.notes,caps.encode(combined[:2]))
        with TemporaryDirectory() as temp:
            file=Path(temp)/"derived.receipt"
            file.write_bytes(combined[2])
            checked=verified_journal(data.host,image,file)
        require(checked==journal,"different detached derived receipt")
        result={}
        for name,(ids,extra) in samples.items():
            q=[data.requests[kind][i] for i in ids] if ids is not None else [
                [*r[:-1],sessions.release(kind,data.views[kind][r[0]])[2]] for r in extra]
            truth=wanted(data,q)
            keypart,needed,gen=query_packet("routed-v1",groups,data.tree,data.raw,q,truth)
            runs=active_runs(needed)
            blocks=[[[rec.wire() for rec in archive.records[a:b]],archive.open_range(a,b)] for a,b in runs]
            packet=[b"SWrout01",catalog,[],blocks,keypart]
            wire,prices=codec.encode(packet)
            got,metric=routed_read(kind,cold_source,checked,q,codec.decode(wire))
            require(got==truth,"different actual historical contents under searchable source maps")
            (out/(kind+"-"+name)).write_bytes(wire)
            result[name]=dict(queries=len(q),wire=len(wire),transport=prices,cold=len(context)+len(wire),
                              source_epochs=sum(b-a for a,b in runs),source_map_fields=len(caps.encode(keypart[1])),
                              rank=metric)
        costs[kind]=dict(raw_policy_bound_by="the already required original source/directory receipt",
                         observed_original_head=source[2],derived_receipt_bytes=receipt.stat().st_size,
                         context=len(context),source_catalogue_image=image,results=result)
    return costs


def projection_from_replay(wire, approved, pinned_code, reader, original_inputs, original_journals):
    """Recover the complete position table from bytes already needed for verified full-VM replay."""
    tag,program,regions,release_proof=codec.decode(wire)
    require(tag==b"SWrawV22" and type(regions) is list and type(release_proof) is bytes,
            "invalid shared V2 replay")
    code=pinned_code if program is None else program
    require(type(code) is bytes and sha256(code).digest()==approved,"unapproved V2 mapper")
    boot=b"CPBOOT01"+len(code).to_bytes(4,"little")+code
    require(original_inputs[0]==boot and original_journals[0]==b"CPWASM01"+approved
            and len(regions)+1==len(original_inputs)==len(original_journals),"different replay boot or release count")
    table=Directory(TreeHash,True)
    labels,rows,ends=[],[],[0]
    with TemporaryDirectory() as scratch:
        wasm=Path(scratch)/"policy.wasm"
        wasm.write_bytes(code)
        with policy(reader,wasm,approved) as project:
            for i,region in enumerate(regions,1):
                require(type(region) is list and region and all(type(v) is bytes for v in region),
                        "bad V2 source records")
                base=len(rows)
                require(manifest.raw_input(base,region,tree_catalogue=True)==original_inputs[i],
                        "shared raw records disagree with the actual VM input")
                names=project(region)
                m,_=manifest.make(approved,base,region,names,tree_catalogue=True)
                require(m.statement()==original_journals[i],"wrong reconstructed verified V2 group catalogue")
                for item in region:
                    table.append_leaf(TreeHash.leaf(item))
                rows.extend(region)
                labels.extend(names)
                ends.append(len(rows))
    return SimpleNamespace(raw=rows,labels=labels),table,ends,release_proof


def full_projection_control(kind, source, catalogue, through, issued, regions, policy_id, code, reader,
                            actual_inputs, actual_journals):
    """The complete native input is also an answer payload dictionary. Default to the earliest covering cut."""
    required=sorted(set(range(through+1))|set(issued))
    opening=catalogue.prove(required)
    body=[b"SWrawV22",None,regions[:through],opening]
    cached=codec.encode(body)[0]
    fetched=codec.encode([body[0],code,*body[2:]])[0]
    require(codec.decode(fetched)==[body[0],code,*codec.decode(cached)[2:]],
            "fetched V2 proof differs from the local-code variant")
    projection,tree,ends,paid_opening=projection_from_replay(
        cached,policy_id,code,reader,actual_inputs[:through+1],actual_journals[:through+1])
    views=issuer.verify(source,required,paid_opening)
    for i,n in enumerate(ends):
        size,h,_=sessions.release(kind,views[i])
        require(n==size and h==tree.at(n).root,"replayed raw prefix differs from original native issuance")
    return projection,tree,views,cached,fetched


def source128(case, out):
    """Evaluate the native V2 tree root on exactly the earlier source cuts by paid direct replay."""
    data=open128(case)
    new=Path("tmp/packed-word-trace-2026-11-21")
    program=new/"v2-images/policy.bin"
    runner=Path("tmp/scoped-vm-source-2026-11-22/rv/scoped_prefix_vm")
    profile=vm.Profile.prepare(runner,program,out/"public-abi")
    require(profile.proof_image.hex()==(new/"v2-images/source.id").read_text().strip(),"unexpected universal V2 image")
    policy_id=data.trust.policy
    po2=19
    code=data.wasm.read_bytes()
    require(sha256(code).digest()==policy_id,"incorrect pinned source code")
    ends=[s.size for s in data.views["ordinary"][1:]]
    groups,manifests,_=data_frames("source-v2",policy_id,data.tree,data.raw,data.labels,ends)
    boot_tape=b"CPBOOT01"+len(code).to_bytes(4,"little")+code
    frame_wires=[manifest.raw_input(m.base,data.raw[m.base:m.base+m.count],tree_catalogue=True) for m in manifests]
    journals=[b"CPWASM01"+policy_id]+[m.statement() for m in manifests]
    inputs=[boot_tape]+frame_wires
    source_packet=caps.encode([b"V2rawrun",inputs,journals])
    (out/"source.input").write_bytes(source_packet)
    tag,input_from_wire,public=caps.decode(source_packet)
    require(tag==b"V2rawrun" and len(input_from_wire)==len(public)==len(ends)+1 and
            public[0]==b"CPWASM01"+policy_id,"invalid full-source evidence")
    pre=profile.root
    operations=[]
    with replay.framed_checker([runner,"scope-genesis",program,str(po2),"pause"]) as check:
        for ordinal,(private,journal) in enumerate(zip(input_from_wire,public,strict=True)):
            row=check(private)
            require(row["pre"]==pre.hex() and row["before"]==replay.ZERO_PORT and row["exit"]=="pause"
                    and row["image"]==profile.proof_image.hex() and row["profile"]==profile.abi.hex()
                    and row["po2"]==po2 and row["after"]["offset"]==row["input_size"]==len(private)
                    and row["output"]==vm.output_digest(journal).hex(),"wrong actual V2 replay, port or journal")
            pre=bytes.fromhex(row["post"])
            if ordinal:
                require(journal[:40]==b"CPSRC002"+policy_id and
                        int.from_bytes(journal[40:48],"big")+int.from_bytes(journal[48:56],"big")==ends[ordinal-1],
                        "wrong source-frame cutoff")
            operations.append({k:row[k] for k in ("cycles","paging","segments")})
    meta=[(int.from_bytes(j[40:48],"big"),int.from_bytes(j[48:56],"big"),int.from_bytes(j[56:60],"big"),j[-32:])
          for j in public[1:]]
    # Validate the actual hash of each aligned root list and the raw prefix under every retained native issuance.
    stack=[]
    base=0
    for body,journal in zip(input_from_wire[1:],public[1:],strict=True):
        reader=Reader(body)
        require(reader.number(8)==base,"different source input base")
        tagged=int.from_bytes(reader.take(4),"little")
        count=tagged-(1<<31)
        require(0<count<=1<<20 and int.from_bytes(journal[40:48],"big")==base
                and int.from_bytes(journal[48:56],"big")==count,"original source frame has different extent or format")
        leaves=[TreeHash.leaf(reader.take(int.from_bytes(reader.take(4),"little"))) for _ in range(count)]
        reader.done()
        widths=rfc.aligned_widths(base,base+count)
        raw_roots=rfc.build_roots(leaves,rfc.phase(base,count))
        require(sha256(b"CPRAWS01"+len(widths).to_bytes(4,"big")+b"".join(raw_roots)).digest()==journal[60:92],
                "unbound raw roots in the V2 source")
        for w,h in zip(widths,raw_roots,strict=True):
            rfc.push_aligned(stack,w,h)
        base+=count
        require(rfc.fold([x for _,x in stack])==data.tree.at(base).root,"different original signed prefix")
    results={}
    samples=workloads(data,case)
    compressed_source=codec.encode([b"V2rawrun",input_from_wire,public])[0]
    cached=codec.encode([b"V2rawrun",input_from_wire[1:],public])[0]
    regions=[list(data.raw[a:b]) for a,b in zip([0]+ends,ends)]
    for kind in ("ordinary","grouped"):
        cases={}
        fixed=caps.encode([data.receipts[kind].read_bytes(),data.signature])
        source=sessions.original_source(kind,data.trust,data.images[kind],data.host,data.notes,fixed)
        projections={}
        for name,(ids,extra) in samples.items():
            q=[data.requests[kind][i] for i in ids] if ids is not None else [
                [*r[:-1],sessions.release(kind,data.views[kind][r[0]])[2]] for r in extra]
            indices=sorted({r[0] for r in q}|{source[1].index})
            opening=data.catalogues[kind].prove(indices)
            trusted=issuer.verify(source,indices,opening)
            sessions.checked_requests(kind,q,source,trusted)
            for i,state in trusted.items():
                n,h,_=sessions.release(kind,state)
                require(n==([0]+ends)[i] and h==data.tree.at(n).root,"mismatched original native release")
            expected=wanted(data,q)
            maximum=max((r[1] for r in q),default=0)
            through=bisect_left([0]+ends,maximum)
            schedule=(through,tuple(sorted(set(indices)|set(range(through+1)))))
            if schedule not in projections:
                projections[schedule]=full_projection_control(
                    kind,source,data.catalogues[kind],through,indices,regions,policy_id,code,data.reader,
                    input_from_wire,public)
            projection,checked_tree,checked_views,local_wire,fetched_wire=projections[schedule]
            (out/(kind+"-"+name+"-full-raw-cached")).write_bytes(local_wire)
            (out/(kind+"-"+name+"-full-raw-fetched")).write_bytes(fetched_wire)
            actual_pins=sessions.checked_requests(kind,q,source,checked_views)
            require(all(checked_tree.at(n).root==h for n,h in actual_pins.items()) and wanted(projection,q)==expected,
                    "fully shared replay returned a different original historical answer")
            keypart,needed,_=query_packet("source-v2",groups,data.tree,data.raw,q,expected)
            packet,options=codec.encode([opening,keypart])
            actual_open,actual=codec.decode(packet)
            require(actual_open==opening,"different original view receipt")
            rows,info=answer("source-v2",meta,128,data.tree.at(128).root,q,actual)
            require(rows==expected,"wrong 128-record original source answer")
            (out/(kind+"-"+name)).write_bytes(packet)
            cases[name]=dict(queries=len(q),wire=len(packet),transport=options,old_source_receipt_and_signature=len(fixed),
                             only_selected_native_issuances=len(opening),source_group_fields=len(caps.encode(keypart[1])),
                             frames_with_demand=sum(bool(v) for v in needed),rank=info,
                             full_coalesced_source_frames=through,
                             full_coalesced_wire=len(fixed)+len(fetched_wire),
                             full_coalesced_wire_if_wasm_installed=len(fixed)+len(local_wire),
                             standalone_full_wire=len(fixed)+len(packet)+len(compressed_source),
                             standalone_full_wire_if_wasm_installed=len(fixed)+len(packet)+len(cached))
        results[kind]=cases
    result=dict(verified_external_head=data.sources["ordinary"][2],original_cuts=ends,raw_records=128,
                source_image=profile.proof_image.hex(),source_authority="actual full deterministic V2 VM replay",
                source_wire_uncompressed=len(source_packet),source_operations=operations,
                preinstalled_program_bytes=program.stat().st_size,wasm_bytes=len(code),results=results)
    (out/"source128.json").write_text(json.dumps(result,indent=2)+"\n")
    return result


def main():
    cli=argparse.ArgumentParser()
    cli.add_argument("case",choices=("ct","go","counter","routed-sabre","v2-sabre128","v2-go128"))
    cli.add_argument("out",type=Path)
    args=cli.parse_args()
    args.out.mkdir(parents=True,exist_ok=True)
    if args.case=="routed-sabre":
        result=routed_source(args.out)
        (args.out/"routed.json").write_text(json.dumps(result,indent=2)+"\n")
        print({kind:result[kind]["results"]["dense"]["cold"] for kind in result})
    elif args.case.startswith("v2-"):
        result=source128("sabre" if args.case=="v2-sabre128" else "go",args.out)
        print(args.case,{k:v["dense"]["wire"] for k,v in result["results"].items()})
    else:
        result=v2(args.case,args.out)
        result["negative_controls"]=malformed()
        (args.out/"v2.json").write_text(json.dumps(result,indent=2)+"\n")
        print(args.case,{k:v["wire"] for k,v in result["results"].items()})


if __name__=="__main__":
    main()
