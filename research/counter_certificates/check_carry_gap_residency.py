"""Compare a previously paid raw cache and independently verify both original native index families."""

from copy import deepcopy
from pathlib import Path
from hashlib import sha256
import json
import sys

from check_carry_gap_restore import AREA,Case,fresh,transport
from external_prefix_caps import encode
from original_extension_indexes import build_case
from packed_digit_runs import require
from shared_manifest_source import encode as manifest_tape
from rolling_carry_catalog import group_delta
from shared_window_genesis import record_tape


def test(case):
    d=Case(case)
    try:
        db=build_case(case,d.dates[-1])
        manifests=[group_delta(d.trust.policy,d.dates[i],s[3],s[4],s[5],s[6])[0]
                   for i,s in enumerate(d.steps)]
        results=[]
        n=len(d.steps)
        # Each retained prefix is validated against the old held token during every invocation.
        caches=[]
        for a in range(n):
            raw=d.rows[:d.dates[a]]
            path=d.out/("retained-raw-"+str(a)+".cbor")
            path.write_bytes(encode(raw))
            caches.append(path)
        with (d.out/"report.json").open() as f: base_report=json.load(f)
        panels={(r["start"],r["end"]):r for r in base_report["panels"]}
        for b in range(1,n+1):
            for a in range(b):
                req=[d.holds[a],[a,b,d.dates[b]],sum(d.questions[a+1:b+1],[])]
                target=[d.holds[b],d.states[b],d.pins[a:b],d.answer_digest(req[2])]
                raw_cfg=[*d.cfg,str(caches[a])]
                row=dict(a=a,b=b,local_raw_prefix_bytes=sum(map(len,d.rows[:d.dates[a]])),
                         local_cache_file_bytes=caches[a].stat().st_size)
                remaining=d.rows[d.dates[a]:d.dates[b]]
                for mode in ("canonical","enrolled"):
                    cert,scope=(d.steps[b-1][2],b"CARRY") if mode=="enrolled" else (None,None)
                    choices=(transport([b"CGwarm01",cert,scope,d.steps[b-1][-1],d.dates[1:b+1],i,record_tape(remaining,i)])
                             for i in range(3))
                    wire=min(choices,key=len)
                    (d.out/f"{a}-{b}"/("cached-"+mode+".wire")).write_bytes(wire)
                    got,time=fresh(raw_cfg,req,wire)
                    require(got[:4]==target,"resident raw split has wrong native history or answers")
                    row["cached_"+mode]=len(wire)
                _,packet,_=d.columns(a,b,req[2])
                older=manifest_tape(manifests[:a]) if a else b""
                native=[b"CGboth01",packet[1],older,*packet[2:]]
                wire=transport(native)
                (d.out/f"{a}-{b}"/"both-native.wire").write_bytes(wire)
                result,time=fresh(d.cfg,req,wire)
                expected=[]
                for i in range(a+1,b+1):
                    o=db.views["ordinary"][i]
                    g=db.views["grouped"][i]
                    expected.append([o.encode(),g.index,g.root,g.cut.wire(),g.row_root,g.birth_root])
                require(result[0][:4]==target and result[1]==expected,"different actual stock-authorized BI/BG2 native roots")
                row.update(both_native_wire=len(wire),old_manifest_bytes=len(older),
                           original_native_view_digest=sha256(encode(expected)).hexdigest(),
                           bulk=panels[a,b]["arms"]["bulk"]["bytes"])
                results.append(row)
        a=2;b=n
        extra=[*sum(d.questions[a+1:b+1],[]),d.questions[1][0]]
        req=[d.holds[a],[a,b,d.dates[b]],extra]
        wire,packet,_=d.columns(a,b,extra)
        actual,_=fresh(d.cfg,req,wire)
        require(actual[3]==d.answer_digest(extra),"unrelated ancient raw issue")
        changed=deepcopy(packet);changed[-1][0][0][1]=bytes(32)
        fresh(d.cfg,req,transport(changed),deny=True)
        changed=[b"CGboth01",packet[1],manifest_tape(manifests[:a])[:-1],*packet[2:]]
        fresh(d.cfg,req,transport(changed),deny=True)
        report=dict(case=d.name,prices=results,extra_authenticated_old_clock_queries=1,
                    negatives=["unlicensed ancient raw pin","tampered prior normalized manifest"],
                    genuine_source_generator=json.loads((Path("tmp/large-original-source-2026-11-22")/case/
                                                          str(d.dates[-1])/"publisher-cost.json").read_bytes()))
        (d.out/"residency.json").write_text(json.dumps(report,indent=2)+"\n")
        print(d.name,len(results),"all old/new BI and BG2 snapshots matched",flush=True)
    finally: d.raw.close()


if __name__=="__main__":
    for case in sys.argv[1:]:test(case)
