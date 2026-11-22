"""Verify a real cumulative checkpoint capsule, old native views and cold byte-complete original answers."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import check_shared_window_service as existing
import external_prefix_caps as caps
from rank_envelope_batch import Tariff
import shared_window_codec as transport
from shared_manifest_source import from_binary_job
import source_head_capsule as heads


def prepare(data,out):
    frames=from_binary_job(data.trust,data.ordinary.job()[0])
    author=heads.Publisher(data.trust,data.tree,frames)
    stop=len(frames)
    for a,b in ((0,stop),(0,stop-1),(stop-1,stop)):
        d=out/f"{a}-{b}"
        d.mkdir(parents=True,exist_ok=True)
        job,claim=author.job(a,b)
        (d/"input").write_bytes(job)
        (d/"expected").write_bytes(claim)
    return author


def check(data,case,image,out):
    author=prepare(data,out)
    stop=len(author.frames)
    single=[out/f"0-{stop}"/"receipt"]
    parts=[out/f"0-{stop-1}"/"receipt",out/f"{stop-1}-{stop}"/"receipt"]
    held=heads.verify(data.trust,image,single,data.host,data.signature,data.notes)
    assert held==heads.verify(data.trust,image,parts,data.host,data.signature,data.notes)
    assert held.state==author.states[-1] and held.signed_size==data.sources["ordinary"][2]
    for i,state in enumerate(author.states):
        assert heads.at(held,i,author.proof(i))==(state.size,state.raw,state.chain)
    for bad in (parts[1:],parts[::-1],parts+parts[:1]):
        try:
            heads.verify(data.trust,image,bad,data.host,data.signature,data.notes)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted an unanchored capsule")
    raw=data.requests["ordinary"]
    sessions=existing.workloads(data,case)
    sessions.update({f"through-{i}":([j for j,r in enumerate(raw) if r[0]<=i],None) for i in range(stop)})
    golden=existing.load(data.graph,"answers")
    sizes={}
    for label,(ids,extra) in sessions.items():
        requests=([raw[j] for j in ids] if ids is not None else
                  [[*row[:-1],data.views["ordinary"][row[0]].mapping] for row in extra])
        expected=tuple(existing.wanted(data,requests))
        if ids is not None:
            assert all(sha256(caps.encode(result)).digest()==golden[j] for j,result in zip(ids,expected,strict=True))
        packet,stats=heads.build(data,author,requests,Tariff())
        wire,_=transport.encode(packet)
        unpacked=transport.decode(wire)
        for kind in ("ordinary","grouped"):
            qs=(requests if kind=="ordinary" else [[*r[:-1],data.views[kind][r[0]].root] for r in requests])
            actual,s=heads.read(kind,held,qs,unpacked)
            assert actual==expected and stats["cost"]==s["bytes"]-s["table_bytes"]
        envelope=caps.encode([b"SHcold01",[single[0].read_bytes()],data.signature,unpacked])
        assert heads.cold("ordinary",data.trust,image,data.host,data.notes,requests,envelope)[0]==expected
        if packet[1]:
            altered=[packet[0],bytes([packet[1][0]^1])+packet[1][1:],packet[2]]
            try:
                heads.read("ordinary",held,requests,altered)
            except ValueError:
                pass
            else:
                raise AssertionError("changed original historical cutoff verified")
        (out/(label+".wire")).write_bytes(wire)
        ctx=len(caps.encode([single[0].read_bytes(),data.signature]))
        sizes[label]=dict(cold=ctx+len(wire),context=ctx,query=len(wire),cut_proof=len(packet[1]),
                          epochs=stats["expanded_epochs"],requests=len(requests))
    results=dict(semantic=held.state.size,signed_size=held.signed_size,receipt=single[0].stat().st_size,
                 split_receipts=sum(p.stat().st_size for p in parts),sessions=sizes)
    (out/"results.json").write_text(json.dumps(results,sort_keys=True)+"\n")
    return results


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("prepare","check"))
    p.add_argument("case",choices=("sabre","go"))
    p.add_argument("directory",type=Path)
    p.add_argument("--image",type=Path)
    a=p.parse_args()
    s=existing.open128(a.case)
    if a.action=="prepare":
        prepare(s,a.directory)
    else:
        assert a.image is not None
        print(json.dumps(check(s,a.case,a.image.read_text().strip(),a.directory),sort_keys=True))
