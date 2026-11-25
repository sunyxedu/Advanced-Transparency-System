"""Check the residency-aware offline optimum and physically replay all its admissible tariffs."""

from copy import deepcopy
from dataclasses import asdict
from pathlib import Path
from random import Random
import json
import sys

from carry_gap_contact import earliest_left
from carry_gap_ownership import optimize,separable
from check_carry_gap_frontier import material
from check_carry_gap_restore import Case,fresh,transport
from external_prefix_caps import decode,encode
from packed_digit_runs import require


def independently(n,allowed,left,columns,raw):
    best=None
    def visit(i,h,paid):
        nonlocal best
        if i==n:
            best=paid if best is None else min(paid,best)
            return
        for j in sorted(allowed):
            if not left[j]<=i<j: continue
            for amt in columns.get((h,i,j),{}).values(): visit(j,h,paid+amt)
            for amt in raw.get((h,j),{}).values(): visit(j,j,paid+amt)
    visit(0,0,0)
    return best


def exact():
    rng=Random(1867);cases=0
    for n in range(1,7):
        for _ in range(90):
            allowed={i for i in range(1,n+1) if rng.randrange(5)}
            d=[rng.randrange(i,n+1) for i in range(1,n+1)]
            left=earliest_left(list(range(n+1)),d)
            f={m:([rng.randrange(12) for i in range(n+1)],[rng.randrange(12) for i in range(n+1)]) for m in ("a","b")}
            columns={(h,i,j):{m:s[i]+e[j] for m,(s,e) in f.items()} for j in range(1,n+1) for i in range(j) for h in range(i+1)}
            raw={(h,j):{"raw":rng.randrange(25)} for j in range(1,n+1) for h in range(j)}
            a=optimize(n,allowed,left,columns,raw);b=separable(n,allowed,left,f,raw)
            want=independently(n,allowed,left,columns,raw)
            assert (a.cost if a else None)==(b.cost if b else None)==want
            cases+=1
    return cases


def adapt(d,a,b,h,packet,used):
    tag,cert,*fields=deepcopy(packet)
    body=[tag,cert,*fields]
    first=0 if tag==b"CGgen001" else a
    stop=d.dates[h]
    for i,frame in enumerate(body[5],first):
        mapped=sorted({v.head.lo[1] for v in d.frames[i]})
        frame[2]=b"".join(d.units[p] for p in mapped if p>=stop and p not in used)
    body[9]=[d.rows[p] for p in sorted(used) if p>=stop]
    return [b"CGloc001",cert,tag,*body[2:]]


def run(case):
    d=Case(case)
    try:
        n=len(d.steps);column={};raw_reg={};raw_any={};lifts={};request_cost={};checks=0
        for j in range(1,n+1):
            for h in range(j):
                local=d.out/f"{h}-{j}"
                # Future contacts may use this raw tape at a later held directory i without
                # retransmitting the old cache [0,h) or trusting its labels.
                raw_reg[h,j]={**raw_reg.get((h-1,j),{}),"raw_registered@"+str(h):(local/"cached-enrolled.wire").stat().st_size}
                raw_any[h,j]={**raw_any.get((h-1,j),{}),"raw_only@"+str(h):(local/"cached-canonical.wire").stat().st_size,
                             **raw_reg[h,j]}
                raw_reg[h,j]["raw_full_registered"]=(d.out/f"0-{j}"/"raw_registered.wire").stat().st_size
                raw_any[h,j].update(raw_full=(d.out/f"0-{j}"/"raw_only.wire").stat().st_size,
                                    raw_full_registered=raw_reg[h,j]["raw_full_registered"])
            for i in range(j):
                local=d.out/f"{i}-{j}"
                req=decode((local/"request").read_bytes())
                used={p for ps in d.outputs(req[2]) for p in ps}
                want=[d.holds[j],d.states[j],d.pins[i:j],d.answer_digest(req[2])]
                for h in range(i+1):
                    cache=d.out/("retained-raw-"+str(h)+".cbor")
                    cfg=[*d.cfg,str(cache),h]
                    modes=["bulk","separate","old_carry"]
                    if d.flat_for(j)[0]==j:modes.append("bplus_recovery")
                    prices={};wires={}
                    for mode in modes:
                        old=(local/(mode+".wire")).read_bytes()
                        new=transport(adapt(d,i,j,h,material(old),used)) if h else old
                        wires[mode]=min((old,new),key=len);prices[mode]=len(wires[mode])
                    chosen=min(prices,key=prices.get)
                    declared=[*req,h]
                    request_cost[h,i,j]=len(encode(declared))
                    got,_=fresh(cfg,declared,wires[chosen])
                    require(got[:4]==want,"raw-aware source edge failed under its actual cached-prefix state")
                    checks+=1
                    current={m+"@"+str(h):p for m,p in prices.items()}
                    column[h,i,j]={**column.get((h-1,i,j),{}),**current}
                    # A complete calendar prefix contained in the actually returned raw answers
                    # can also be retained. No unrelated non-returned hashes are treated as bytes.
                    cursor=d.dates[h]
                    while cursor in used: cursor+=1
                    k=h
                    while k<j and d.dates[k+1]<=cursor: k+=1
                    lifts[h,i,j]=k
                    if h<i:
                        for kind,label in [("raw_only","canonical"),("raw_registered","enrolled")]:
                            packet=(d.out/f"{h}-{j}"/("cached-"+label+".wire")).read_bytes()
                            result,_=fresh(cfg,declared,packet)
                            require(result[:4]==want,"partial prefix failed against later held directory")
                            checks+=1
        plans={}
        for name,available,lag in (("immediate",set(range(1,n+1)),0),("delay1",set(range(1,n+1)),1),
                                   ("delay2",set(range(1,n+1)),2),("terminal",{n},n),
                                   ("discrete",set(range(2,n+1,2))|{n},2)):
            left=earliest_left(list(range(n+1)),[min(n,i+lag) for i in range(1,n+1)])
            outputs={}
            for role,raw in [("registered",raw_reg),("canonical",raw_any)]:
                plan=optimize(n,available,left,column,raw,lifts)
                outputs[role]=asdict(plan)
                outputs[role+"_roundtrip"]=asdict(optimize(n,available,left,column,raw,lifts,request_cost=request_cost))
                outputs[role+"_space_curve"]=[
                    dict(retained_raw_body_bytes=sum(map(len,d.rows[:d.dates[cap]])),
                         retained_raw_file_bytes=len(encode(d.rows[:d.dates[cap]])),
                         bytes=optimize(n,available,left,column,raw,lifts,cache_cap=cap).cost)
                    for cap in range(n+1)]
            plans[name]=outputs
        out=dict(case=d.name,deadline_plans=plans,previous_prefix_modes_checked=checks,
                 possible_source_states=len(column),every_shorter_raw_prefix_may_be_reused=True,sampled_returned_raw_promotions=sum(k!=s[0] for s,k in lifts.items()),
                 allowed_storage="contiguous originally delivered raw prefixes at registered releases",
                 source_presence="each nonraw edge cryptographically rechecked under its winning physical packet",
                 capture_readiness="cost assumes the selected current source has been produced by its declared contact")
        (d.out/"owned.json").write_text(json.dumps(out,indent=2)+"\n")
        print(d.name,checks,plans,flush=True)
    finally:d.raw.close()


if __name__=="__main__":
    print("independent owned-cache optima",exact(),flush=True)
    for case in sys.argv[1:]:run(case)
