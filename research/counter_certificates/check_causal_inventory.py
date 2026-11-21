"""Check causal source seals, unknown-key gaps and raw windows at immediate and later original anchors."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import causal_inventory as inv
import causal_inventory_lookup as lookup
from check_ct_certified_service import policy
from check_static_rsa_vector import read as public_group
from check_versioned_original_source import verified_source
import checkpoint_manifest as manifest
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import hash_row_forest as hashes
import lifetime_quotients as lifetime
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path,verify_consistency
import versioned_slot_log as log


def reject(operation):
    try:
        operation()
    except ValueError:
        return
    raise AssertionError("incorrect causal evidence accepted")


def check_shared_query(snapshot, direct, size, root, bridge, key, low, latest, want):
    packet = snapshot.query(key, low, size, latest)
    actual, reference = caps.decode(packet), caps.decode(direct)
    assert actual[0][0] == reference[0][0] and actual[1:] == reference[1:]
    result = lookup.read_original(snapshot.p, snapshot.cut, snapshot.seal, size, root, bridge,
                                  key, low, size, latest, packet, temporal_openings=True)
    assert result == want
    return len(packet)


def exercise(p,raw,tree,labels,cuts,frames,*,dense=True,temporal_openings=False):
    a=inv.Archive(p,tree,raw)
    for frame,stop in zip(frames,cuts,strict=True):
        a.append(frame,labels[a.state.size:stop])
    cp=p.initial_cut()
    assert cp==a.cuts[0]
    for expected,frame,packet in zip(a.cuts[1:],frames,a.trace_packets,strict=True):
        cp=inv.verify_trace(p,cp,frame,packet)
        assert cp==expected and cp.state.raw==tree.at(cp.state.size).root
    worker=lifetime.Batch(p.seal,[c.anchor(p) for c in a.cuts],a.lives())
    seals=worker.prepare()
    snapshots=[lookup.Snapshot(a,c,s) for c,s in zip(a.cuts,seals,strict=True)]
    shared = lookup.HistoricalSnapshots(a, a.cuts, seals) if temporal_openings else None
    history = [shared.snapshot(i) for i in range(len(a.cuts))] if shared else []
    shared_original = shared_later = 0
    for cp,seal in zip(a.cuts,seals,strict=True):
        rows=a.live_at(cp.state.size)
        assert lifetime.direct(p.seal,cp.anchor(p),(a.factors[r.ordinal] for r in rows.values()))==seal
    keys=sorted({k for group in labels for k in group})[:24]+[b"absent-verified-slot-log.example"]
    if not dense: keys=keys[:3]+keys[-1:]
    cases=returned=payload=original_bytes=later_bytes=original_bridge=later_bridge=0
    max_proofs=0
    head=snapshots[-1]
    for cut_index, snapshot in enumerate(snapshots):
        cp=snapshot.cut
        sizes=range(cp.state.size+1) if dense else sorted({0,cp.state.size//2,cp.state.size})
        for size in sizes:
            root=tree.at(size).root
            old_bridge=consistency_path(tree.at(cp.state.size),size)
            future_bridge=consistency_path(tree.at(head.state.size),size)
            for key in keys:
                for low in {0,size//2,size}:
                    truth=tuple((i,raw[i]) for i in range(low,size) if key in labels[i])
                    for latest in (False,True):
                        want=truth[-1:] if latest else truth
                        first=snapshot.query(key,low,size,latest)
                        second=head.query(key,low,size,latest)
                        assert lookup.read_original(p,cp,snapshot.seal,size,root,old_bridge,key,low,size,latest,first)==want
                        assert lookup.read_original(p,head.cut,head.seal,size,root,future_bridge,key,low,size,latest,second)==want
                        if shared:
                            shared_original += check_shared_query(history[cut_index], first, size, root, old_bridge,
                                                                  key, low, latest, want)
                            shared_later += check_shared_query(history[-1], second, size, root, future_bridge,
                                                               key, low, latest, want)
                        cases+=1; returned+=len(want); payload+=sum(len(v) for _,v in want)
                        original_bytes+=len(first); later_bytes+=len(second)
                        original_bridge+=32*len(old_bridge); later_bridge+=32*len(future_bridge)
                        max_proofs=max(max_proofs,len(caps.decode(first)[3]),len(caps.decode(second)[3]))
    pairs=sum(len(a.cuts)-i for i in range(len(a.cuts)))
    for j,new in enumerate(a.cuts):
        for i,old in enumerate(a.cuts[:j+1]):
            inv.check_past(p,old,new,a.past(i,j))
    last=head.cut
    fake=caps.decode(head.seal)
    fake[0]=p.seal.be.wire(1)
    reject(lambda:p.seal.verify(last.anchor(p),caps.encode(fake)))
    v=caps.decode(head.query(keys[-1],0,last.state.size,False))
    v[0][1]=p.seal.be.wire(1)
    if len(head.live)>1:
        reject(lambda:lookup.query(p,last.state,head.z,keys[-1],0,last.state.size,False,caps.encode(v)))
    selective=lookup.Snapshot(a,head.cut,head.seal,labels=keys[:1])
    assert selective.query(keys[0],0,last.state.size,True)==head.query(keys[0],0,last.state.size,True)
    result = dict(created=last.state.produced,spent=last.state.consumed,live=len(head.live),issuances=len(a.cuts),
                  checked_original_windows=cases,checked_later_anchor_windows=cases,returned_records=returned,
                  returned_payload_bytes=payload,most_perkey_anchors=max_proofs,original_query_bytes=original_bytes,
                  later_query_bytes=later_bytes,original_bridge_hash_bytes=original_bridge,later_bridge_hash_bytes=later_bridge,
                  seal_bytes=len(head.seal),all_seal_bytes=sum(map(len,seals)),local_transition_bytes=sum(map(len,a.trace_packets)),
                  verified_issuance_pairs=pairs,batch=worker.work,interval_factors=worker.attachments,
                  setup=p.seal.be.identity.hex(),raw=last.state.raw.hex())
    if shared:
        # Verification modes are selected by the client. Both readers reject packets from the other mode.
        for candidate, mode in ((head, True), (history[-1], False)):
            packet = candidate.query(keys[0], 0, last.state.size, True)
            reject(lambda: lookup.query(p, last.state, head.z, keys[0], 0, last.state.size, True,
                                        packet, temporal_openings=mode))
        result['temporal'] = dict(original_query_bytes=shared_original, later_query_bytes=shared_later,
                                  checked_original_windows=cases, checked_later_anchor_windows=cases,
                                  stored_members=shared.members.attachments,
                                  stored_bridges=sum(v is not None for layer in shared.members.bridges for v in layer),
                                  path_exponent_bits=shared.members.path_exponent_bits)
    return a, result


def synthetic(group, *, temporal_openings=False):
    key=b"repeating"
    labels=[[],[key],[b"second",key,key],[],[b"middle"],[key],[b"second"],[b"third"],[key],[]]
    raw=[caps.encode([i,ls]) for i,ls in enumerate(labels)]
    tree=Directory(TreeHash,True)
    for row in raw: tree.append_leaf(TreeHash.leaf(row))
    p=inv.Profile(b"inventory-test",sha256(b"keys").digest(),sha256(b"boot").digest(),sha256(b"source").digest(),group,128)
    cuts=[1,3,5,7,8,9,10]
    prior,base=p.initial_vm,0
    frames=[]
    for stop in cuts:
        src,_=manifest.make(p.policy,base,raw[base:stop],labels[base:stop],tree_catalogue=True)
        after=sha256(bytes([stop])).digest()
        frames.append(log.SourceFrame(prior,after,src.statement()));prior,base=after,stop
    a,result=exercise(p,raw,tree,labels,cuts,frames,dense=False,temporal_openings=temporal_openings)
    # Construct a locally well-typed alternative last update from a genuinely created but already consumed row.
    i=cuts.index(9)
    v=caps.decode(a.packets[i])
    k=inv.route(key)
    stale=next(row for row,death in zip(a.rows,a.died,strict=True) if row.key==k and row.count==1 and death is not None)
    item=v[2][0][0]
    local=hashes.Archive(p.posts(k))
    local.append(p.event_leaf(k,a.events[k][0]))
    assert local.cuts[-1].root==stale.postings
    event=p.event(k,2,item[0],item[1],stale.chain)
    _,proof=local.append(p.event_leaf(k,event))
    item[2:]=[stale.wire(),proof]
    wrong=inv.verify(p,a.states[i],frames[i],caps.encode(v))
    assert wrong.raw==a.states[i+1].raw and wrong.spent!=a.states[i+1].spent
    incorrect=inv.Cut(wrong,a.cuts[i+1].history)
    attempted=lifetime.direct(p.seal,incorrect.anchor(p),(a.factors[r.ordinal] for r in a.live_at(9).values()))
    reject(lambda:p.seal.verify(incorrect.anchor(p),attempted))
    result["stale_spend_rejected_at_seal"]=True
    return result


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("parameters",type=Path)
    parser.add_argument("--setup-id",required=True)
    for name in ("corpus","verifier","reader","wasm","host","program","trace","output"):
        parser.add_argument("--"+name,type=Path)
    parser.add_argument("--ct-log",choices=("sabre","argon"))
    parser.add_argument("--cuts",nargs="+",type=int)
    parser.add_argument("--po2",type=int,default=19)
    parser.add_argument("--temporal-openings", action='store_true')
    args=parser.parse_args()
    group=public_group(args.parameters)
    require(group.identity.hex()==args.setup_id,"wrong signed inventory group")
    if args.corpus:
        source=verified_source(args)
        sample,signed_size,policy_id,profile,boot,initial,frames,work,origin,source_id=source
        p=inv.Profile(origin,policy_id,boot.root,source_id,group,max(64,args.cuts[-1]))
        with policy(args.reader,args.wasm,policy_id) as mapper:
            labels=[mapper([row])[0] for row in sample.rows[:args.cuts[-1]]]
        a,result=exercise(p,sample.rows,sample.tree,labels,args.cuts,frames,temporal_openings=args.temporal_openings)
        full=sample.tree.at(sample.end)
        for state in a.states:
            verify_consistency(state.size,sample.end,state.raw,full.root,consistency_path(full,state.size))
        result.update(origin=origin.decode(),original_signed_size=signed_size,authenticated_sample_size=sample.end,
                      original_cuts=args.cuts,source=work,bootstrap=initial,source_image=profile.proof_image.hex())
    else:
        result=synthetic(group,temporal_openings=args.temporal_openings)
    encoded=json.dumps(result,indent=2)
    if args.output: args.output.write_text(encoded+"\n")
    print(encoded)


if __name__=="__main__":
    main()
