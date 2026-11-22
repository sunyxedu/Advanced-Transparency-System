"""Serve independently replayed large Go BI views, retaining certified and computed-only chronology separately."""

import argparse
from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from time import perf_counter
from types import SimpleNamespace

import binary_historical_control as binary
from check_shared_window_genesis import config, count_python_sha256, inputs
from check_signed_projection import load
import checkpoint_manifest as manifest
from checkpoint_service import State
from ct_balance_log import route
import external_prefix_caps as caps
from fork_checkpoint import append
from packed_digit_runs import require
from scaled_go_direct_source import CALENDAR, REFERENCE, SIZE, build_native, original
import scaled_go_rank_control as ranked
import scaled_go_trace_service as service
import shared_window_codec as codec
import shared_window_genesis as replay
from shared_window_service import pack_questions, read_questions


def held_history():
    store,trust,_,_,_,go=config('go')
    p=store.parent
    actual=binary.verify_source(trust,(p/'final-binary_issuances.id').read_text().strip(),
                [store/'final-control/ordinary.receipt'],Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host'),
                load(store,'signed-head'),go)
    return {i:binary.at(actual,*wire) for i,wire in enumerate(load(store/'ordinary','views'))}


def build(output,*,save=True):
    trust,_,_,_,rows,tree,_=original()
    labels=caps.decode((output/'native-labels.cbor').read_bytes())
    check=json.loads((output/'source.json').read_bytes())
    require(len(labels)==SIZE and sha256(caps.encode(labels)).hexdigest()==check['labels_digest'],
            'the verified independent native projection changed')
    held=held_history()
    bank=binary.Archive(trust.rules(),trust,tree,rows)
    chain=bank.states[0].vm
    base=0
    start=perf_counter()
    for i,end in enumerate(CALENDAR,1):
        slab=rows[base:end]
        names=labels[base:end]
        m,_=manifest.make(trust.policy,base,slab,names)
        journal=m.statement()
        after=append(chain,journal)
        bank.append(SimpleNamespace(before=chain,after=after,journal=journal),slab,names)
        require(bank.states[i].state.raw==tree.at(end).root,'different experimental raw release')
        if i in held:
            require(held[i]==bank.states[i].state,'historically certified BI root changed')
        chain,base=after,end
    server_seconds=perf_counter()-start
    views={r.index:r.state for r in bank.states}
    require(views[0]==held[0],'wrong BI genesis')
    if save:
        (output/'views.cbor').write_bytes(caps.encode([v.encode() for v in views.values()]))
        (output/'certified-views.cbor').write_bytes(caps.encode([v.encode() for v in held.values()]))
    positions=defaultdict(list)
    for p,group in enumerate(labels):
        for k in set(group): positions[k].append(p)
    brief=dict(frames=len(CALENDAR),signed_policy=trust.policy.hex(),physical_held_sizes=[v.size for v in held.values()],
               computed_larger_roots=len(views)-len(held),measured_server_build_seconds=server_seconds,
               prefix_receipt_priced=0,independently_inspected_old_issuance_receipt_bytes=(config('go')[0]/'final-control/ordinary.receipt').stat().st_size,
               online_server_native_tapes_bytes=sum(map(len,bank.tapes)),current_key_names=len(positions))
    return rows,tree,labels,bank,views,positions,brief


def workloads(rows,tree,labels,views,positions):
    old,golden,_=inputs('go','ordinary','dense')
    actual=service.truth(positions,rows,old)
    require([sha256(caps.encode(v)).digest() for v in actual]==golden,'different complete archived 128 history')
    inverse={route(k).to_bytes(32,'big').hex():k for k in positions}
    miss=b'checkpoint-work.absent.'
    require(miss not in positions,'held absent workload key changed')
    inverse[route(miss).to_bytes(32,'big').hex()]=miss
    # Independently reconstruct the original public Merkle² comparison's normalized ordinal sequence, on ITS 16-row grid.
    normalized=defaultdict(list)
    ordinal=0
    for base in range(0,SIZE,16):
        last={key:i for i,names in enumerate(labels[base:base+16],base) for key in names}
        for k in sorted(last):
            normalized[k].append((last[k],ordinal))
            ordinal+=1
    window=[]
    cases=json.loads(REFERENCE.read_bytes())
    require(ordinal==cases['normalized'] and cases['records']==SIZE,'different original native comparison events')
    ends=[0,*CALENDAR]
    for original in cases['queries']:
        k=inverse[original['Route']]
        hi,lo=original['High'],original['Low']
        last=original['Kind']=='latest'
        selected=[o for p,o in normalized[k] if lo<=p<hi]
        require((selected[-1:] if last else selected)==(original['Positions'] or []),
                'different original Merkle-square group query')
        i=bisect_left(ends,hi)
        q=[i,hi,tree.at(hi).root,k,lo,hi,last,views[i].mapping]
        answer=service.truth(positions,rows,[q])[0]
        require(len(answer)==original['OriginalOutputs'] and sum(len(v) for _,v in answer)==original['OriginalPayloadBytes'],
                'different original source answer extent or byte lengths')
        window.append(q)
    rng=Random(20261122)
    keys=sorted(positions)
    extra=[]
    for j in range(46):
        n=rng.randrange(1,SIZE+1)
        i=bisect_left(ends,n)
        k=keys[rng.randrange(len(keys))] if j%4 else miss
        extra.append([i,n,tree.at(n).root,k,min(n,rng.randrange(n+1)),n,bool(j%2),views[i].mapping])
    single=next(q for q in window if q[1]==SIZE and q[6] and service.truth(positions,rows,[q])[0])
    return {'certified-128-dense':old,'previous-210':window,'mixed-256':window+extra,'tip-single':[single]}


def produce(output):
    rows,tree,labels,bank,views,positions,summary=build(output)
    tasks=workloads(rows,tree,labels,views,positions)
    for name,qs in tasks.items():
        folder=output/name
        folder.mkdir(exist_ok=True)
        req=codec.encode(pack_questions(qs))[0]
        (folder/'request').write_bytes(req)
        wanted=service.truth(positions,rows,qs)
        (folder/'golden').write_bytes(caps.encode([sha256(caps.encode(a)).digest() for a in wanted]))
        modes=['hull-old','hull-tip','bands-tip','full-tip','hull-earliest','full-earliest','rank-near','rank-tip']
        if name!='certified-128-dense': modes+=['literal-old','literal-tip']
        prices={}
        for mode in modes:
            start=perf_counter()
            if mode.startswith('rank-'):
                p,engine=ranked.emit(bank,views,tree,rows,qs,mode)
                extra=dict(rank=engine)
            else:
                p=service.emit(bank,views,tree,rows,positions,qs,mode)
                extra=dict(checked_native_bands_or_individuals=len(p[1]),raw_bridge_bytes=len(caps.encode(p[2])))
            w,opts=codec.encode(p)
            (folder/mode).write_bytes(w)
            prices[mode]=dict(actual_bytes=len(w),wire_options=opts,encoding_and_proof_seconds=perf_counter()-start,**extra)
        distinct={p for a in wanted for p,_ in a}
        (folder/'prices.json').write_text(json.dumps(dict(requests=len(qs),request_wire=len(req),records_returned=sum(map(len,wanted)),
                        output_bytes=sum(len(v) for a in wanted for _,v in a),distinct_output_bodies=len(distinct),
                        distinct_output_bytes=sum(len(rows[p]) for p in distinct),warm=prices),indent=2)+'\n')
    (output/'archive.json').write_text(json.dumps(summary,indent=2)+'\n')
    return summary


def detached(output,*,mode='installed'):
    _,trust,_,wasm,reader,go=config('go')
    records=caps.decode((output/'views.cbor').read_bytes())
    reported={i:State.decode(v) for i,v in enumerate(records)}
    # These are the four application-held states separately checked against the real original issuance receipt.
    held={i:State.decode(v) for i,v in enumerate(caps.decode((output/'certified-views.cbor').read_bytes()))}
    require([v.size for v in held.values()]==[0,16,20,128],'incorrect original held calendar')
    require(all(held[i]==reported[i] for i in held),'independently certified old source views differ')
    names=('certified-128-dense','previous-210','mixed-256','tip-single')
    questions={name:read_questions(codec.decode((output/name/'request').read_bytes())) for name in names}
    gold={k:caps.decode((output/k/'golden').read_bytes()) for k in names}
    source_mode='installed' if mode=='approved-native' else mode
    wire=(output/(source_mode+'.wire')).read_bytes()
    if mode=='approved-native':
        reader,original_function=build_native(output)
        independent=json.loads((output/'source.json').read_bytes())
        require(sha256(reader.read_bytes()).hexdigest()==independent['native_binary']
                and original_function==independent['native_function'],'different compiled original native realization')
    qs=[q for name in names for q in questions[name]]
    fresh={}
    start=perf_counter()
    with count_python_sha256() as sha:
        result,work=replay.read(trust,'ordinary',CALENDAR,qs,wire,reader,wasm if source_mode=='installed' else None,go,
                               observed_views=fresh,transport_batch=256)
    time=perf_counter()-start
    views={i:State(*v) for i,v in fresh.items()}
    require(views==reported and all(views[i]==held[i] for i in held),'different live-replay experimental or certified root')
    cursor=0
    for name in names:
        count=len(questions[name])
        require([sha256(caps.encode(r)).digest() for r in result[cursor:cursor+count]]==gold[name],
                'different historical answer on actual source replay')
        cursor+=count
    stats={}
    for name in names:
        q=questions[name]
        folder=output/name
        cost=json.loads((folder/'prices.json').read_bytes())
        measures={}
        for strategy,price in cost['warm'].items():
            blob=(folder/strategy).read_bytes()
            require(len(blob)==price['actual_bytes'],'different actual native response width')
            begin=perf_counter()
            with count_python_sha256() as measured:
                if strategy.startswith('rank-'):
                    answers,_=ranked.answer(views,q,codec.decode(blob))
                else:
                    answers=service.answer(views,q,codec.decode(blob))
            elapsed=perf_counter()-begin
            require([sha256(caps.encode(v)).digest() for v in answers]==gold[name],'wrong detached native key-window proof')
            measures[strategy]=dict(bytes=len(blob),sha256=measured,decoded_verified_seconds=elapsed)
        stats[name]=dict(**{k:v for k,v in cost.items() if k!='warm'},native=measures,
                         best_received=min((v['bytes'],k) for k,v in measures.items()))
    report=dict(mode=mode,source_response_bytes=len(wire),local_source_seconds=time,python_sha256=sha,work=work,
                verified_every_application_root=len(views),actually_certified_issuance_sizes=[v.size for v in held.values()],
                publicly_computed_later_issuances=len(views)-len(held),checked_query_groups=stats,
                verifier_state_bytes=len(caps.encode([v.encode() for v in views.values()])),signed_scope='raw Go history')
    (output/('detached-'+mode+'.json')).write_text(json.dumps(report,indent=2)+'\n')
    return report


def adversarial(output):
    _,trust,_,wasm,reader,go=config('go')
    source=(output/'installed.wire').read_bytes()
    views={i:State.decode(v) for i,v in enumerate(caps.decode((output/'views.cbor').read_bytes()))}
    folder=output/'previous-210'
    q=read_questions(codec.decode((folder/'request').read_bytes()))
    wire=codec.decode((folder/'rank-near').read_bytes())
    checks=[]
    def reject(name,fn):
        try: fn()
        except ValueError: checks.append(name)
        else: raise AssertionError('accepted '+name)
    reject('hidden-native-directory',lambda:ranked.answer(views,q,[*wire[:2],bytes(32),*wire[3:]]))
    reject('truncated-native-rank-proof',lambda:ranked.answer(views,q,[*wire[:-1],wire[-1][:-1]]))
    wrong=[*q[0][:-1],bytes(32)]
    reject('substituted-old-BI-pin',lambda:ranked.answer(views,[wrong,*q[1:]],wire))
    wrong_raw=q[0][:]
    wrong_raw[2]=bytes(32)
    reject('substituted-raw-pin',lambda:ranked.answer(views,[wrong_raw,*q[1:]],wire))
    observed={};retained={}
    end=views[max(views)]
    faked=[[max(views),end.size,end.raw,b'computed-window',end.size,end.size,True,bytes(32)]]
    reject('late-mismatched-computed-root',lambda:replay.read(trust,'ordinary',CALENDAR,faked,source,
            reader,wasm,go,observed_views=observed,retained_records=retained,transport_batch=256))
    require(not observed and not retained,'failed public trace leaked a verified cache or accepted prefix')
    (output/'negative.json').write_text(json.dumps(dict(failed_closed=checks,
        unpublished_states_after_rejected_trace=len(observed),unpublished_caches_after_rejected_trace=len(retained)),indent=2)+'\n')
    return checks


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('method',choices=('produce','installed','fetched','approved-native','negative'))
    cli.add_argument('folder',type=Path)
    args=cli.parse_args()
    if args.method=='produce': print(produce(args.folder))
    elif args.method=='negative': print(adversarial(args.folder))
    else:
        report=detached(args.folder,mode=args.method)
        print(report['mode'],report['verified_every_application_root'],report['source_response_bytes'],
              {n:v['best_received'] for n,v in report['checked_query_groups'].items()})
