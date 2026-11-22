"""Verify frame-only original windows under the same signed raw head and each advertised source view."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import check_shared_window_service as existing
import external_prefix_caps as caps
import rank_column_sessions as columns
import shared_window_codec as transport
from shared_manifest_source import from_binary_job
import source_head_capsule as capsule
import source_stack_capsule as stacks


def run(s,case,root,stack_root=None):
    frames=from_binary_job(s.trust,s.ordinary.job()[0])
    author=capsule.Publisher(s.trust,s.tree,frames)
    count=len(frames)
    receipt=root/case/f"0-{count}"/"receipt"
    image=(root/"head.id").read_text().strip()
    if stack_root is None:
        checked=capsule.verify(s.trust,image,[receipt],s.host,s.signature,s.notes)
        assert checked.state==author.states[-1]
    else:
        from check_source_stack_capsule import author as make_stack
        author=make_stack(s)
        receipt=stack_root/case/f"0-{count}"/"receipt"
        image=(stack_root/"stack.id").read_text().strip()
        checked=stacks.verify(s.trust,image,[receipt],s.host,author.ending(),s.signature,s.notes)
        assert checked.state==author.states[-1]
    jobs=existing.workloads(s,case)
    base=s.requests["ordinary"]
    for i in range(1,count+1):
        lo,hi=author.states[i-1].size,author.states[i].size
        keys=sorted({r[3] for r in base})
        jobs["column-"+str(i)]=None,[[i,hi,s.views["ordinary"][i].raw,k,lo,hi,last,None]
                                     for k in keys for last in (False,True)]
    gold=existing.load(s.graph,"answers")
    report={}
    for session,(ids,extra) in jobs.items():
        q=[base[i] for i in ids] if ids is not None else extra
        expected=tuple(existing.wanted(s,q))
        if ids is not None:
            assert all(sha256(caps.encode(a)).digest()==gold[i] for a,i in zip(expected,ids,strict=True))
        prices={}
        for kind in (("source","ordinary","grouped") if stack_root is None else ("stack",)):
            if kind in ("source","stack"):
                scheme=stacks if kind=="stack" else capsule
                pins=[scheme.record(j,st.size,st.raw,st.chain) for j,st in enumerate(author.states)]
                file,program=receipt,image
            else:
                pins=[existing.sessions.release(kind,v)[2] for v in s.views[kind]]
                file,program=s.receipts[kind],s.images[kind]
            qs=[[*r[:-1],pins[r[0]]] for r in q]
            packet,stats=columns.prepare(s,author,qs,kind)
            wire,_=transport.encode(packet)
            context=[file.read_bytes(),s.signature]
            if kind=="stack":
                context.append(list(author.ending()))
            ctx=caps.encode(context)
            source=checked if kind in ("source","stack") else s.sources[kind]
            answer,m=columns.read(kind,source,qs,transport.decode(wire))
            assert answer==expected and stats["cost"]==m["bytes"]-m["table_bytes"]
            assert columns.cold(kind,s.trust,program,s.host,s.notes,qs,ctx,transport.decode(wire))[0]==expected
            if session=="column-1":
                altered=[packet[0],[],packet[2],b"",packet[4]]
                try:
                    columns.read(kind,source,qs,altered)
                except ValueError:
                    pass
                else:
                    raise AssertionError("omitted required original source coverage")
            prices[kind]=dict(cold=len(wire)+len(ctx),proof_wire=len(wire),context=len(ctx),**stats)
            out=(stack_root or root)/case
            (out/(session+"-"+kind+".column")).write_bytes(wire)
        report[session]=prices
        print(session,{k:v["cold"] for k,v in prices.items()},flush=True)
    ((stack_root or root)/case/"column-results.json").write_text(json.dumps(report,sort_keys=True)+"\n")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("case",choices=("sabre","go"))
    p.add_argument("root",type=Path)
    p.add_argument("--stack-root",type=Path)
    args=p.parse_args()
    run(existing.open128(args.case),args.case,args.root,args.stack_root)
