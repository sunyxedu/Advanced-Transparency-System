"""Price fresh registration, retained bytes and the true compressed contact menu independently."""

from dataclasses import asdict
from functools import lru_cache
from itertools import combinations
import json
from pathlib import Path
import sys

from carry_splice_reader import unpack as csp
from check_carry_gap_restore import AREA,Case,fresh
from carry_gap_contact import measured,earliest_left,fewest_contacts
from external_prefix_caps import decode,encode
from multihead_repair_receiver import best_transport
from ordered_catalog_cold_crossover import best
from packed_digit_runs import require
from shared_window_genesis import record_tape


def material(wire):
    if wire.startswith(b"CGZ1"):
        n=int.from_bytes(wire[4:8],"big")
        cert=csp(wire[8:8+n]);tag,*rest=csp(wire[8+n:])
        return [tag,cert,*rest]
    return csp(wire)


@lru_cache(maxsize=16)
def compressed(data):
    return best_transport(data)[0]


def strong(packet):
    if type(packet[1]) is bytes: return best(packet,compressed(packet[1]))[0]
    return best_transport(packet)[0]


def run(case):
    d=Case(case)
    try:
        n=len(d.steps)
        panels=json.loads((d.out/"report.json").read_bytes())["panels"]
        resident=json.loads((d.out/"residency.json").read_bytes())["prices"]
        usage={(r["a"],r["b"]):r for r in resident}
        tables={k:{} for k in ("enrolled_download","enrolled_roundtrip","canonical","externally_cached_enrolled","externally_cached_canonical")}
        for r in panels:
            a,b=r["start"],r["end"]
            arms=r["arms"]
            admitted={m:v["bytes"] for m,v in arms.items() if m not in ("bplus_query","raw_only")
                      and (m!="bplus_recovery" or r["bplus_usable_at_contact"])}
            tables["enrolled_download"][a,b]=admitted
            tables["enrolled_roundtrip"][a,b]={m:v+r["query_bytes"] for m,v in admitted.items()}
            tables["canonical"][a,b]={**admitted,"raw_only":arms["raw_only"]["bytes"]}
            paid=usage[a,b]
            tables["externally_cached_enrolled"][a,b]={**admitted,"cached_enrolled":paid["cached_enrolled"]}
            tables["externally_cached_canonical"][a,b]={**tables["canonical"][a,b],"cached_canonical":paid["cached_canonical"],
                                             "cached_enrolled":paid["cached_enrolled"]}
        plans={}
        for name,available,lag in (("immediate",range(1,n+1),0),("delay1",range(1,n+1),1),
                                   ("delay2",range(1,n+1),2),("terminal",[n],n),("even",sorted({*range(2,n+1,2),n}),2)):
            deadlines=[min(n,i+lag) for i in range(1,n+1)]
            left=earliest_left(list(range(n+1)),deadlines)
            plans[name]={name:asdict(measured(table,left,available)) for name,table in tables.items()}
            plans[name]["causal_minimum_contacts"]=fewest_contacts(list(range(n+1)),deadlines,available)
        signs={}
        for name,tab in tables.items():
            rels=[]
            for a,i,j,b in combinations(range(n+1),4):
                value=lambda x,y:min(tab[x,y].values())
                rels.append(value(a,j)+value(i,b)-value(a,b)-value(i,j))
            signs[name]=dict(negative=sum(x<0 for x in rels),positive=sum(x>0 for x in rels),zero=rels.count(0))
        expanded=[]
        for a in (0,n-2):
            b=n;folder=d.out/f"{a}-{b}"
            req=decode((folder/"request").read_bytes())
            expected=[d.holds[b],d.states[b],d.pins[a:b],d.answer_digest(req[2])]
            case_cost={}
            for mode in ("bulk","separate","old_carry","raw_only","raw_registered","bplus_recovery","bplus_query",
                         "cached-canonical","cached-enrolled","both-native"):
                wire=(folder/(mode+".wire")).read_bytes()
                obj=material(wire)
                # The original query and body are fixed. Grant every raw role all three original native row orders.
                if obj[0] in (b"CGraw001",b"CGwarm01"):
                    start=d.dates[a] if obj[0]==b"CGwarm01" else 0
                    candidates=([*obj[:-2],k,record_tape(d.rows[start:],k)] for k in range(3))
                else: candidates=(obj,)
                wire=min([wire,*[strong(v) for v in candidates]],key=len)
                (folder/(mode+".best")).write_bytes(wire)
                cfg=[*d.cfg,str(d.out/("retained-raw-"+str(a)+".cbor"))] if mode.startswith("cached-") else d.cfg
                got,t=fresh(cfg,req,wire)
                if mode=="bplus_query": require(got[0]==expected[3],"stronger B+ transport changed original responses")
                else:
                    answer=got[0] if mode=="both-native" else got
                    require(answer[:4]==expected,"stronger packet changed recovered native or raw states")
                case_cost[mode]=len(wire)
            expanded.append(dict(a=a,b=b,bytes=case_cost))
            print(d.name,a,b,case_cost,flush=True)
        (d.out/"frontier.json").write_text(json.dumps(dict(contact_plans=plans,quadrangle_differences=signs,
                                                           expanded_transport=expanded,full_prefix_independently_provisioned_at_each_externally_cached_contact=True),indent=2)+"\n")
    finally: d.raw.close()


if __name__=="__main__":
    for case in sys.argv[1:]: run(case)
