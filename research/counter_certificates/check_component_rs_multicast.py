"""Compare ordinary RS component broadcasts with the same independently signed multihead repair requests."""

import argparse
from hashlib import sha256
import json
from random import Random
from time import perf_counter

from check_shared_native_histories import obtain
from check_shared_window_service import wanted
import component_rs_repair as control
import external_prefix_caps as caps
from multihead_pascal_service import JointOrigin,origin_pool
from packed_digit_runs import require
from prefix_moment_archive import ROOT
from public_repair_service import unwire,wire
import shared_window_genesis as original
from shared_window_service import release
from universal_row_repair import symbols


def cache(s,dates):
    rng=Random(419);plan=[];locals=[]
    for j,n in enumerate(dates):
        missing=min(n//2,8 if j<2 else 24)
        ids=rng.sample(range(n),missing+1);holes=ids[:missing];wrong=ids[-1]
        guess=list(s.raw[:n])
        for i in holes:guess[i]=b''
        guess[wrong]=s.raw[(wrong+1)%n]
        total=sum(len(symbols(v)) for v in s.raw[:n])
        payload=sum(len(symbols(s.raw[i])) for i in ids)
        plan.append([n,total,5,missing+2,payload]);locals.append((set(holes),wrong,guess))
    return plan,locals


def run(case):
    end=144 if case=='go' else 464
    s=obtain(case,end);dates=[v.size for v in s.views['ordinary'][1:]]
    plan,locals=cache(s,dates)
    reference=json.loads((ROOT/('multi-'+case+'.json')).read_text())
    require(reference['plan']==plan,'different historical damage schedules or payload lengths')
    before=perf_counter();bundle=control.encode(s.raw,plan);publish=perf_counter()-before
    signed=origin_pool(s,dates)
    transmitted=wire([b'HRcomu01',dates,bundle,signed])
    folder=ROOT/(case+str(end));(folder/'multi-component-rs.public').write_bytes(transmitted)
    tag,declared,packet,signal=unwire(transmitted)
    require(tag==b'HRcomu01' and declared==dates and packet[1]==plan,'different multicast after transport')
    family=JointOrigin(s.trust.origin,declared,*signal,s.notes);checks=[];parts=[]
    for j,(holes,wrong,guess) in enumerate(locals):
        n,z,lanes,r,m=plan[j]
        start=perf_counter();recovered,work=control.repair(packet,j,guess,holes,1);elapsed=perf_counter()-start
        require(recovered==list(s.raw[:n]) and work['suspect']==sorted([*holes,wrong]),'not the complete original historical prefix')
        parts.append(dict(end=n,flattened=z,qpascal_local_words=lanes*min(n,r)+min(z,m),
                          ordinary_decoder_seconds=elapsed,**work))
        base=[q for q in s.requests['ordinary'] if q[0]<=j+1]
        for kind in ('ordinary','grouped'):
            qs=base if kind=='ordinary' else [[*q[:-1],release(kind,s.views[kind][q[0]])[2]] for q in base]
            gold=wanted(s,qs)
            actual,stats=original.read_rows(s.trust,kind,dates[:j+1],qs,family.at(n),recovered,s.reader,s.wasm,s.notes,
                                          through_terminal=True,transport_batch=256)
            require(list(actual)==list(gold),'incorrect original native historical window')
            checked=dict(role=kind,end=n,questions=len(qs),outputs=sum(map(len,actual)),erasures=len(holes),
                         answer=sha256(caps.encode([sha256(caps.encode(q)).digest() for q in actual])).hexdigest())
            require(checked==reference['queries'][len(checks)] and stats['external_signed_size']==s.sources[kind][2],
                    'different independently checked original queries, answers or signed endpoint')
            checks.append(checked)
    words=sum(map(len,packet[2]))//8
    require(words==reference['union_field_words'],'ordinary RS missed the shared scalar-word optimum')
    # Deliberately duplicate a partial component and truncate a real one. Public framing must reject either.
    for extra in (False,True):
        modified=[packet[0],packet[1],list(packet[2])]
        modified[2][0]=modified[2][0]+bytes(8) if extra else modified[2][0][:-8]
        try:control.components(modified,0)
        except ValueError:pass
        else:raise AssertionError('accepted altered ordinary component length')
    return dict(case=case,plan=plan,component_ranges=control.layout(plan),queries=checks,subscriber_costs=parts,
                union_field_words=words,unshared_field_words=reference['unshared_field_words'],packet_bytes=len(transmitted),
                qpascal_packet_bytes=reference['packet_bytes'],signed_head_words=len(signal[1])//32,
                new_source_replayed=False,original_replay_per_consumer=True,source_repair_generation_seconds=publish,
                signed_size=s.sources['ordinary'][2],sha256=sha256(transmitted).hexdigest())


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=('go','sabre'));a=p.parse_args()
    print(json.dumps(run(a.case),sort_keys=True))
