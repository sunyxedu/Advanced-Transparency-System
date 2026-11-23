"""Compare the predictor program with exhaustive schedules and independently executed stateful source journals."""

from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random

from check_ct_certified_service import policy
from check_lifetime_fused_source import current,queries
from check_shared_window_service import wanted
import checkpoint_manifest as manifest
from ct_semantic_index import varint
from detached_graph_read import signed_link
import external_prefix_caps as caps
import licensed_record_projection as prior
import mixed_predictor_runs as runs
import mixed_ranked_frames as ranked
from packed_digit_runs import require
from rfc_catalog_query import consistency_path,verify_consistency
import shared_manifest_source as carry


def exhaustive():
    rng=Random(8122)
    for _ in range(180):
        m=rng.randrange(1,6)
        lengths=[rng.randrange(1,8) for _ in range(m)]
        phases=range(3)
        init,unit=rng.randrange(5),rng.randrange(3)
        patches={(a,t):[b'x'*rng.choice((0,0,0,2,8,130)) for _ in range(a,m)] for a in range(m) for t in phases}
        choices=runs.optimize(lengths,phases,lambda a,b,t:iter(patches[a,t][:b-a]),start_price=init,step_price=unit)
        optimum=None
        for mask in range(1<<(m-1)):
            cuts=[0,*[j for j in range(1,m) if mask>>(j-1)&1],m]
            for active in product(phases,repeat=len(cuts)-1):
                program=bytearray()
                calls=starts=0
                for a,b,t in zip(cuts,cuts[1:],active):
                    d=patches[a,t][:b-a]
                    program.extend(varint(b-a)+bytes([2*t+bool(any(d))]))
                    if any(d):
                        for v in d:
                            program.extend(varint(len(v))+v)
                    if t:
                        starts+=1
                        calls+=sum(lengths[a:b])+t-1
                n=len(program)
                key=n+init*starts+unit*calls,n,starts,calls
                optimum=key if optimum is None else min(optimum,key)
        require(choices[0]==optimum,'different literal forecast schedule optimum')


def counter(s):
    fixture=Path('tmp/full-vm-prefix-2026-11-21')
    wasm=fixture/'counter.wasm'
    digest=sha256(wasm.read_bytes()).digest()
    dates=[1,3,8]
    original=s.raw[:8]
    current=s.views['ordinary'][-1]
    signed_link(s.trust.origin,s.signature,current,s.notes)
    verify_consistency(8,current.size,s.tree.at(8).root,current.raw,tuple(consistency_path(s.tree.at(current.size),8)))
    with policy(s.reader,wasm,digest) as execute:
        truth=execute(original)
    q=[[0,0,b'',k,0,0,False,b''] for k in sorted({k for names in truth for k in names})]
    src=[(fixture/'frames-counter'/str(i)/'source.journal').read_bytes() for i in range(3)]
    lo=0
    for i,end in enumerate(dates):
        require(manifest.make(digest,lo,original[lo:end],truth[lo:end])[0].statement()==src[i],
                'actual persistent mapper differs from the genuine native frame')
        lo=end
    result=[]
    for group in ({1,2},{0,2},{1}):
        ids=ranked._coordinates(dates,group)
        bodies={p:original[p] for p in ids}
        data,stats=runs.make(dates,group,bodies,truth,q,(s.reader,wasm),digest,max_warmup=2)
        labels=runs.read(dates,group,bodies,q,(s.reader,wasm),digest,data)
        require(all(labels[p]==set(truth[p]) for p in ids),'incorrect persistent counter label')
        naive=prior.predictions(s.reader,wasm,digest,ids,bodies,True)
        changes=sum(naive[p]!=set(truth[p]) for p in ids)
        legacy=prior.patch_labels(q,8,ids,naive,truth=truth)
        for i in group:
            lo=dates[i-1] if i else 0
            end=dates[i]
            m,_=manifest.make(digest,lo,original[lo:end],[labels[p] for p in range(lo,end)])
            require(m.statement()==src[i],'state program changes independently checked original journal')
        result.append(dict(frames=sorted(group),uncorrected_global_differences=changes,
                           previous_global_feedback_bytes=len(caps.encode(legacy)),phase_program=stats))
    require(result[0]['uncorrected_global_differences'] and result[0]['phase_program']['mapper_calls']==8
            and result[0]['phase_program']['bytes']==10,'expected seven real rows and one speculative warmup')
    return result


def main():
    exhaustive()
    s,parent,signed=current('sabre',464)
    qs=queries(s)
    pub=ranked.Publisher(s,qs)
    chosen={0,3}
    program,stats=pub.plan_predictor(chosen,max_warmup=0)
    body,_=pub.body(chosen,state_program=program)
    original=carry.authenticate(s.trust,parent,s.host)
    args=(original,signed,s.notes,qs)
    mapper=(s.reader,s.wasm)
    result,_=ranked.read_projection(*args,body,mapper)
    require(result==tuple(wanted(s,qs)),'different genuine deployed-source answer')
    bad=list(body)
    bad[5]=runs.TAG+varint(len(chosen))+bytes([0])
    try:
        ranked.read_projection(*args,bad,mapper)
    except ValueError:
        pass
    else:
        raise AssertionError('accepted stateful recipe with missing real route output')
    out=dict(exhaustive=180,stock_sabre=stats,stateful=counter(s))
    destination=Path('tmp/mixed-ranked-frames-2026-11-23')
    destination.mkdir(exist_ok=True,parents=True)
    (destination/'predictor.json').write_text(json.dumps(out,indent=2)+'\n')
    print(out,flush=True)


if __name__=='__main__':
    main()
