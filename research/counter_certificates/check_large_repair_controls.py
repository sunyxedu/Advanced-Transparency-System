"""Price personalized and common ordinary replacement records on exactly the same near-complete large Go snapshots."""

from pathlib import Path
import json
from hashlib import sha256
from time import perf_counter
from bench_temporal_native_source import inputs
from check_shared_window_genesis import config
import external_prefix_caps as caps
import shared_window_genesis as original
from licensed_record_projection import read_positions
from prefix_moment_archive import ROOT
from public_repair_service import wire,unwire
import shared_window_codec as codec
from shared_window_service import read_questions


def run():
    root=ROOT/'large-public';dates,source,req,g=inputs('large','ordinary','archive')
    q=read_questions(codec.decode(req.read_bytes()))
    signal,records,_=original.unpack(source.read_bytes(),dates[-1])
    _,trust,_,wasm,reader,go=config('go')
    report={};cases=json.loads((root/'family.json').read_bytes())['pairs'];combined=sorted({x for pair in cases for x in pair})
    def packet(ids):
        return wire([b'HRpatch1','ordinary',signal,list(dates),list(ids),[records[i] for i in ids]])
    for j,pair in enumerate(cases):
        _,n,pos,raw=caps.decode((root/(str(j)+'.cache')).read_bytes())
        cache=dict(zip(sorted(read_positions(n,pos)),raw,strict=True))
        this={}
        for label,ids in [('targeted',sorted(pair)),('union',combined)]:
            msg=packet(ids);tag,_,sig,calendar,coordinates,bodies=unwire(msg)
            repaired={**cache,**dict(zip(coordinates,bodies,strict=True))}
            assert len(repaired)==n and calendar==list(dates)
            t=perf_counter()
            answers,work=original.read_rows(trust,'ordinary',dates,q,sig,[repaired[i] for i in range(n)],
                                           reader,wasm,go,through_terminal=True,transport_batch=256)
            seconds=perf_counter()-t
            assert caps.encode([sha256(caps.encode(v)).digest() for v in answers])==g.read_bytes()
            this[label]=dict(wire=len(msg),patch_bytes=len(wire([coordinates,bodies])),seconds=seconds,
                             signed_size=work['external_signed_size'])
        report[j]=this
    out=dict(source_only_all_raw=source.stat().st_size,omniscient_sender_positions=cases,receivers=report,
             declared_targeted_model='publisher knows both the missing index and the stale index at each recipient')
    (root/'literal-controls.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n')
    print([(v['targeted']['wire'],v['union']['wire']) for v in report.values()])


if __name__=='__main__':run()
