"""Verify original raw/query equivalence and lifetime stack accounting at real and adversarial calendars."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import pack
from types import SimpleNamespace

import check_shared_window_service as controls
from ct_cold_disclosure import TreeHash
from ct_publication_cost import internal_hashes
import external_prefix_caps as caps
from rank_envelope_batch import Tariff
from rank_page_cover import Directory
import rank_source_windows as windows
from rfc_catalog_query import consistency_path
from rfc_source_batch import aligned_widths
import shared_manifest_source as original
import shared_window_codec as transport
import source_stack_capsule as stack


def author(data):
    headers=[]
    for i,tape in enumerate(data.ordinary.tapes):
        assert tape[:9]==b"CPWIT001\x04"
        a,b=data.views["ordinary"][i:i+2]
        statement=tape[81:205]
        off=205+32*a.size.bit_count()
        # Take only the original fixed-size statement and native tiles from the producer.
        widths=aligned_widths(a.size,b.size)
        roots=[tape[off+32*j:off+32*j+32] for j in range(len(widths))]
        hdr=stack.Header.original(data.trust.policy,statement,roots)
        assert (hdr.base,hdr.count)==(a.size,b.size-a.size)
        headers.append(hdr)
    return stack.Publisher(data.trust,headers)


def prepare(data,folder):
    a=author(data)
    end=len(a.headers)
    for i,j in ((0,end),(0,end-1),(end-1,end)):
        out=folder/f"{i}-{j}"
        out.mkdir(parents=True,exist_ok=True)
        job,expected,stats=a.job(i,j)
        (out/"input").write_bytes(job)
        (out/"expected").write_bytes(expected)
        (out/"native.json").write_text(json.dumps(stats)+"\n")
    return a


def check(data,case,folder,image):
    a=prepare(data,folder)
    e=len(a.headers)
    single=[folder/f"0-{e}"/"receipt"]
    pieces=[folder/f"0-{e-1}"/"receipt",folder/f"{e-1}-{e}"/"receipt"]
    ending=a.ending()
    original_state=stack.verify(data.trust,image,single,data.host,ending,data.signature,data.notes)
    assert original_state==stack.verify(data.trust,image,pieces,data.host,ending,data.signature,data.notes)
    assert original_state.state==a.states[-1]
    for i,s in enumerate(a.states):
        assert stack.at(original_state,i,a.at(i))==(s.size,data.tree.at(s.size).root,s.chain)
    for bad in (pieces[::-1],pieces[1:]):
        try:
            stack.verify(data.trust,image,bad,data.host,ending,data.signature,data.notes)
        except ValueError:
            pass
        else:
            raise AssertionError("disconnected original stack transition")
    sessions=controls.workloads(data,case)
    allq=data.requests["ordinary"]
    sessions.update({f"through-{i}":([j for j,r in enumerate(allq) if r[0]<=i],None) for i in range(e)})
    gold=controls.load(data.graph,"answers")
    result={}
    ctx=len(caps.encode([single[0].read_bytes(),data.signature,list(ending)]))
    for name,(ids,extra) in sessions.items():
        q=[allq[j] for j in ids] if ids is not None else [[*r[:-1],data.views["ordinary"][r[0]].mapping] for r in extra]
        truth=tuple(controls.wanted(data,q))
        if ids is not None:
            assert all(sha256(caps.encode(ans)).digest()==gold[j] for j,ans in zip(ids,truth,strict=True))
        last=max(r[0] for r in q)
        body,_=windows.build(data,q,Tariff(),cover_index=last)
        old=a.at(last)
        wire,_=transport.encode([old,body])
        opening,decoded=transport.decode(wire)
        for kind in ("ordinary","grouped"):
            qs=q if kind=="ordinary" else [[*r[:-1],data.views[kind][r[0]].root] for r in q]
            assert stack.read(kind,original_state,qs,opening,decoded)[0]==truth
        if opening:
            try:
                stack.read("ordinary",original_state,q,opening[:-1]+bytes([opening[-1]^1]),decoded)
            except ValueError:
                pass
            else:
                raise AssertionError("changed historical peaks accepted")
        result[name]=dict(requests=len(q),cutoff=last,old_opening=len(old),query=len(wire),cold=ctx+len(wire))
        if last:
            # Give the control its already issued, genuinely retained native receipt at this exact cutoff.
            receipt=Path("tmp/recursive-source-2026-11-20")/("source-"+case)/str(last)/"source.receipt"
            carry=original.authenticate(data.trust,receipt,data.host)
            signature=list(data.signature)
            signature[3]=list(consistency_path(data.tree.at(signature[1]),a.states[last].size))
            control_wire,_=transport.encode(body)
            assert windows.read("ordinary",carry,signature,q,transport.decode(control_wire),data.notes)[0]==truth
            result[name]["retained_source_cold"]=len(control_wire)+len(caps.encode([receipt.read_bytes(),signature]))
    report=dict(signed_size=original_state.signed_size,semantic_size=a.states[-1].size,context=ctx,sessions=result,
                receipt=single[0].stat().st_size,split=sum(p.stat().st_size for p in pieces))
    (folder/"results.json").write_text(json.dumps(report,sort_keys=True)+"\n")
    return report


def arithmetic():
    rng=Random(281)
    policy=sha256(b"arithmetic policy").digest()
    trust=SimpleNamespace(policy=policy,raw_image=sha256(b"image").digest())
    verified=0
    for n in (1,3,16,47,256):
        tree=Directory(TreeHash,True)
        for i in range(n):
            tree.append_leaf(TreeHash.leaf(pack(">Q",i)))
        for ends in (list(range(1,n+1)),[n],sorted({n,*[rng.randrange(1,n+1) for _ in range(12)]})):
            headers=[]
            start=total=0
            for end in ends:
                tiles=[]
                p=start
                for w in aligned_widths(start,end):
                    tiles.append(tree.at(end).subroot(p,w))
                    p+=w
                h=sha256(b"CPRAWS01"+pack(">I",len(tiles))+b"".join(tiles)).digest()
                desc=b"CPSRC001"+policy+pack(">QQI",start,end-start,0)+h+sha256(b"CPGRPS01"+bytes(4)).digest()
                headers.append(stack.Header.original(policy,desc,tiles))
                start=end
                total+=len(tiles)
            archive=stack.Publisher(trust,headers)
            e=len(ends)
            full=archive.job(0,e)[2]
            assert full["outside_pops"]==0 and full["raw_pops"]==total-n.bit_count()
            assert full["history_pops"]==e-e.bit_count()
            individual=[archive.job(i,i+1)[2] for i in range(e)]
            assert sum(a["raw_pops"]+a["history_pops"] for a in individual)==total+e-n.bit_count()-e.bit_count()
            for i in range(e+1):
                raw,history=archive.ending(i)
                state=archive.states[i]
                assert stack.open_peaks(0,state.size,state.raw,raw)==tree.at(state.size).root
                assert stack.open_peaks(1,i,state.history,history)==archive.catalogue.at(i).root
                verified+=1
    exact=[]
    for exponent in (4,8,12,16):
        n=1<<exponent
        canonical=2*internal_hashes(range(1,n+1))
        pushes=2*n
        pops=2*(n-1)
        # Every push here is a separate raw/issuance step. Each popped node predates the call.
        assert canonical == n*exponent
        exact.append(dict(records=n,canonical_raw_and_issuance_internal=canonical,
                          stack_pushes=pushes,stack_native_merges=pops,stack_old_checks=pops,
                          stack_total=pushes+2*pops))
    return dict(checked_historical_frontiers=verified,one_record_per_release=exact)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("prepare","check","arithmetic"))
    p.add_argument("--case",choices=("go","sabre"))
    p.add_argument("--folder",type=Path)
    p.add_argument("--image",type=Path)
    args=p.parse_args()
    if args.action=="arithmetic":
        print(json.dumps(arithmetic()))
    elif args.action=="prepare":
        prepare(controls.open128(args.case),args.folder)
    else:
        print(json.dumps(check(controls.open128(args.case),args.case,args.folder,args.image.read_text().strip()),sort_keys=True))
