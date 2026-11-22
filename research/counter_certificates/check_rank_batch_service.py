"""Run joint historical windows from the signed originals, including all earlier native query pins."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import check_shared_window_service as existing
import external_prefix_caps as caps
import rank_batch_service as service
from rank_envelope_batch import Tariff
import shared_window_codec as transport


def case(data,ids,extra,output,name,case_name):
    original=data.requests["ordinary"]
    q=([original[i] for i in ids] if ids is not None else
       [[*row[:-1],data.views["ordinary"][row[0]].mapping] for row in extra])
    goal=tuple(existing.wanted(data,q))
    directory=output/case_name/name
    directory.mkdir(parents=True,exist_ok=True)
    if ids is not None:
        golden=existing.load(data.graph,"answers")
        assert all(sha256(caps.encode(answer)).digest()==golden[i] for answer,i in zip(goal,ids,strict=True))
    ctx=caps.encode([data.receipts["ordinary"].read_bytes(),data.signature])
    source=existing.sessions.original_source("ordinary",data.trust,data.images["ordinary"],data.host,data.notes,ctx)
    req,_=transport.encode(existing.question_wire(q))
    prices={}
    for key,tariff,method in (("bytes",Tariff(),"best"),("hashes",Tariff(0,1),"best"),
                              ("raw",Tariff(),"raw"),("posting",Tariff(),"posting")):
        plain,stats=service.build(data,q,tariff,strategy=method)
        wire,_=transport.encode(caps.decode(plain))
        recovered=caps.encode(transport.decode(wire))
        answers,actual=service.read(source,q,recovered)
        assert answers==goal and stats["cost"] == tariff.byte*(actual["bytes"]-actual["table_bytes"])+tariff.hash*actual["hashes"]
        prices[key]=dict(**stats,hashes=actual["hashes"],proof_wire=len(wire),total_cold=len(wire)+len(ctx),
                         request_bytes=len(req),roundtrip=len(req)+len(wire)+len(ctx))
        (directory/(key+".wire")).write_bytes(wire)
    cold=caps.encode([b"RBcold01",data.receipts["ordinary"].read_bytes(),data.signature,
                      caps.encode(transport.decode((directory/"bytes.wire").read_bytes()))])
    answers,_=service.cold(data.trust,data.images["ordinary"],data.host,data.notes,q,cold)
    assert answers==goal
    result=dict(case=case_name,session=name,requests=len(q),signed_size=source[2],indexed=source[1].state.size,
                unique_raw=len({p for a in answers for p,_ in a}),context=len(ctx),variants=prices)
    (directory/"results.json").write_text(json.dumps(result,sort_keys=True)+"\n")
    return result


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("case",choices=("sabre","go"))
    p.add_argument("output",type=Path)
    p.add_argument("--session",action="append")
    args=p.parse_args()
    data=existing.open128(args.case)
    workloads=existing.workloads(data,args.case)
    for name in args.session or workloads:
        result=case(data,*workloads[name],args.output,name,args.case)
        print(json.dumps(result,sort_keys=True),flush=True)
