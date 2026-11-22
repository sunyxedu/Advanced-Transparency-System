"""Read historical BI and BG2 roots from the original mapper and a jointly reconstructed projection."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace

from check_shared_window_service import open128, wanted, workloads
from check_signed_projection import load
import external_prefix_caps as caps
import rank_source_windows as windows
from shared_manifest_source import authenticate, stored_frame
import shared_window_codec as transport


def run(s,case,root,folder):
    raw_only=SimpleNamespace(trust=s.trust,raw=s.raw,labels=s.labels)
    views=s.views["ordinary"]
    for i,(a,b) in enumerate(zip(views,views[1:])):
        archived,handles=stored_frame(s,i,a.size,b.size,rows=True)
        rebuilt,original=stored_frame(raw_only,i,a.size,b.size,rows=True)
        assert archived==rebuilt and [(k,n.ref) for k,n in handles]==[(k,n.ref) for k,n in original]
        assert stored_frame(s,i,a.size,b.size,rows=False)==(rebuilt,())
    file=root/"recursive-source-2026-11-20"/("source-"+case)/str(len(s.views["ordinary"])-1)/"source.receipt"
    original=file.read_bytes()
    cover=authenticate(s.trust,file,s.host)
    context=caps.encode([original,s.signature])
    gold=load(s.graph,"answers")
    result={}
    sessions=workloads(s,case)
    for i in range(len(s.views["ordinary"])-1):
        sessions["through-"+str(i)]=([j for j,r in enumerate(s.requests["ordinary"]) if r[0]<=i],None)
    for name,(ids,extra) in sessions.items():
        q=([s.requests["ordinary"][i] for i in ids] if ids is not None else
           [[*r[:-1],s.views["ordinary"][r[0]].mapping] for r in extra])
        truth=tuple(wanted(s,q))
        if ids is not None:
            assert all(sha256(caps.encode(a)).digest()==gold[i] for a,i in zip(truth,ids,strict=True))
        packet,counts=windows.build(s,q)
        wire,_=transport.encode(packet)
        decoded=transport.decode(wire)
        for kind in ("ordinary","grouped"):
            qs=q if kind=="ordinary" else [[*r[:-1],s.views[kind][r[0]].root] for r in q]
            checked,stats=windows.read(kind,cover,s.signature,qs,decoded,s.notes)
            assert checked==truth and counts["cost"]==stats["bytes"]-stats["table_bytes"]
        cold=caps.encode([b"RCorig01",original,s.signature,decoded])
        assert windows.cold("ordinary",s.trust,s.host,s.notes,q,cold)[0]==truth
        if name=="sparse-32":
            for index in (1,3):
                bad=decoded.copy()
                bad[index]=bad[index][:-1]
                try:
                    windows.read("ordinary",cover,s.signature,q,bad,s.notes)
                except ValueError:
                    pass
                else:
                    raise AssertionError("truncated original projection accepted")
        (folder/(name+".wire")).write_bytes(wire)
        original_size=None
        if name.startswith("through-"):
            full,_=windows.build(s,q,early=False)
            full_wire,_=transport.encode(full)
            assert windows.read("ordinary",cover,s.signature,q,transport.decode(full_wire),s.notes)[0]==truth
            original_size=len(full_wire)+len(context)
        result[name]=dict(**counts,requests=len(q),hashes=stats["hashes"],proof_wire=len(wire),full_prefix_cold=original_size,
                          total_cold=len(wire)+len(context),indexed=cover.size,signed_size=s.sources["ordinary"][2])
        print(name,result[name],flush=True)
    (folder/"results.json").write_text(json.dumps(result,sort_keys=True)+"\n")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case",choices=("sabre","go"))
    parser.add_argument("folder",type=Path)
    parser.add_argument("--temporary",type=Path,default=Path("tmp"))
    a=parser.parse_args()
    a.folder.mkdir(parents=True,exist_ok=True)
    run(open128(a.case,temporary=a.temporary),a.case,a.temporary,a.folder)
