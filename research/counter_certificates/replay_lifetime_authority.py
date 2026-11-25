"""Establish every searchable head in a fresh process from signed raw bytes and a registered live mapper."""

from bisect import bisect_right
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from resource import RUSAGE_CHILDREN, getrusage, RUSAGE_SELF
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter, process_time

from check_ct_certified_service import policy
from check_raw_rfc_lifetime_service import AREA as SIGNED, checked_context
from check_shared_window_genesis import config
from check_vindex_dated_storage import LARGE, OLD
from check_vindex_lifetime_cache import AREA, NAMES, RAW
from ct_cold_disclosure import TreeHash
import external_prefix_caps as cbor
from packed_digit_runs import require
from vindex_dated_plan import NativePlan
from vindex_external_audit import ExternalAudit


def isolated(origin, frames, context, wasm, expected, vm, note, scratch):
    before=perf_counter()
    local=process_time()
    packet=context.read_bytes()
    _,dates,roots,_,_=cbor.decode(packet)
    signed_size,clock_joins=checked_context(origin,packet,note)
    require(sha256(wasm.read_bytes()).hexdigest()==expected,"unregistered mapper")
    positions=defaultdict(list)
    batches=raw_bytes=raw_blocks=raw_joins=0
    peaks=[]
    with policy(vm,wasm,bytes.fromhex(expected)) as mapper, frames.open("rb") as f:
        t=0
        for start in range(0,dates[-1],128):
            slab=[]
            for p in range(start,min(start+128,dates[-1])):
                prefix=f.read(4)
                require(len(prefix)==4,"missing original frame size")
                length=int.from_bytes(prefix,"big")
                row=f.read(length)
                require(len(row)==length,"short original frame")
                slab.append(row)
                raw_bytes+=length
                raw_blocks+=(length+1+9+63)//64
                h=TreeHash.leaf(row)
                carry=p
                while carry&1:
                    h=TreeHash.join(peaks.pop(),h)
                    raw_joins+=1
                    carry>>=1
                peaks.append(h)
                if p+1==dates[t]:
                    root=peaks[-1]
                    for left in reversed(peaks[:-1]):
                        root=TreeHash.join(left,root)
                        raw_joins+=1
                    require(root==roots[t],"source bytes do not reach an externally bound prefix")
                    t+=1
            normalized=mapper(slab)
            require(len(normalized)==len(slab),"mapper did not return a row for each record")
            for p,names in enumerate(normalized,start):
                for name in set(names):
                    positions[name].append(p)
            batches+=1
        require(t==len(dates) and not f.read(1),"unexpected source extent")
    normalized_time=perf_counter()-before
    def events():
        for name in sorted(positions):
            for p in positions[name]:
                yield name,bisect_right(dates,p)+1,p
    db=ExternalAudit(scratch/"rebuilt")
    try:
        db.build(events(),len(dates))
        pins=[db.root(e)[1] for e in range(len(dates)+1)]
        native_stats=dict(db.stats)
    finally:
        db.close()
    child=getrusage(RUSAGE_CHILDREN)
    return dict(origin=origin,records=dates[-1],cuts=len(dates),signed_size=signed_size,dates=dates,
                map_roots=[h.hex() for h in pins],policy=expected,mapper_bytes=wasm.stat().st_size,mapper_batches=batches,
                distinct_keys=len(positions),positions=sum(map(len,positions.values())),literal_body_bytes=raw_bytes,
                raw_frames_bytes=frames.stat().st_size,raw_calendar_bytes=len(packet),raw_clock_joins=clock_joins,
                raw_leaf_sha_blocks=raw_blocks,raw_history_joins=raw_joins,
                input_wire_with_registered_mapper=frames.stat().st_size+len(packet),
                scratch_native_bytes=sum(f.stat().st_size for f in (scratch/"rebuilt").iterdir()),
                native_operations=native_stats,raw_and_live_mapper_wall=normalized_time,wall=perf_counter()-before,
                parent_cpu=process_time()-local,child_cpu=child.ru_utime+child.ru_stime,
                parent_peak_kib=getrusage(RUSAGE_SELF).ru_maxrss,child_peak_kib=child.ru_maxrss)


def run(case):
    name=NAMES[case]
    origin="go" if case.startswith("go") else case
    _,trust,_,wasm,vm,note=config("go" if origin=="go" else "sabre")
    plan=NativePlan(LARGE if case=="go" else OLD/name/"dated")
    out=AREA/case/"whole"
    context=SIGNED/case/"original-calendar.cbor"
    with TemporaryDirectory(dir=out) as working:
        work=Path(working).resolve()
        cmd=[sys.executable,str(Path(__file__).resolve()),"isolated",origin,str((RAW/case/"raw.frames").resolve()),
             str(context.resolve()),str(wasm.resolve()),trust.policy.hex(),str(vm.resolve()),str(note.resolve()),str(work)]
        result=subprocess.run(cmd,cwd=work,capture_output=True)
        require(result.returncode==0,result.stderr.decode(errors="replace"))
        report=json.loads(result.stdout)
    require(report["map_roots"]==[h.hex() for h in plan.roots] and report["cuts"]==plan.epochs,
            "detached raw replay did not authorize the original complete map calendar")
    (out/"source-authority.json").write_text(json.dumps(report,indent=2)+"\n")
    print(case,report["records"],report["input_wire_with_registered_mapper"],round(report["wall"],3),flush=True)


if __name__=="__main__":
    if sys.argv[1]=="isolated":
        origin,frames,scope,wasm,pin,vm,note,scratch=sys.argv[2:]
        print(json.dumps(isolated(origin,Path(frames),Path(scope),Path(wasm),pin,Path(vm),Path(note),Path(scratch))))
    else:
        run(sys.argv[1])
