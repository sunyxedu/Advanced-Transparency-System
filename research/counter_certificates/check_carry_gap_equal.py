"""Exercise every zero-gap checkpoint and earlier queries already identifiable under its history clock."""

from hashlib import sha256
import json
import sys
from types import SimpleNamespace

from check_carry_gap_restore import Case,fresh,transport
from check_signed_native_hard import raw_sides
from ordered_catalog_receipt import query_packet
from packed_digit_runs import require
from rfc_catalog_query import inclusion_path


def run(case):
    d=Case(case)
    try:
        measured=[]
        for a,t in enumerate(d.dates):
            q=[] if a==0 else list(d.questions[a])
            if a>1:q.append(d.questions[1][0])
            ps=sorted({p for batch in d.outputs(q) for p in batch})
            old=sorted({x[0] for x in q if x[0]<a})
            history=[[d.pins[i-1],list(inclusion_path(d.clock.at(a),i-1))] for i in old]
            proof=[query_packet(d.heads[i],k,lo,hi,latest=last) for i,_,_,k,lo,hi,last in q]
            exact={p:d.rows[p] for p in ps}
            sides=raw_sides(SimpleNamespace(n=t,root=d.pins[a-1][1],subroot=d.raw.subroot),ps,exact) if ps else b""
            obj=[b"CGstay01",d.states[a],history,proof,[exact[p] for p in ps],[sides[i:i+32] for i in range(0,len(sides),32)]]
            wire=transport(obj);request=[d.holds[a],[a,a,t],q]
            result,_=fresh(d.cfg,request,wire)
            require(result[:4]==[d.holds[a],d.states[a],[],d.answer_digest(q)],"different unchanged historical state")
            measured.append(dict(index=a,bytes=len(wire),questions=len(q),source_receipts=0))
        (d.out/"no-change.json").write_text(json.dumps(measured,indent=2)+"\n")
        print(case,len(measured),flush=True)
    finally:d.raw.close()


if __name__=="__main__":
    for case in sys.argv[1:]:run(case)
