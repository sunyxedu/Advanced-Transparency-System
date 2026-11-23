"""Compare joint incidence and the original index/stock source using true signed history and cold readers."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from time import perf_counter

import certified_incidence_service as frames
from check_extended_source_queries import questions,native,checked
from check_interleaved_cold_cost import input_payload
from check_semantic_cut_service import controls,decode
from check_shared_native_histories import ROOT as PREVIOUS
from check_shared_window_service import wanted
import external_prefix_caps as caps
import native_incidence_windows as direct
import predicted_native_incidence as predicted
from native_crossover_reader import carriage,public_config
from original_extension_indexes import build_case
import shared_window_codec as codec
import shared_window_genesis as genesis
from shared_window_service import original_source,pack_questions,read_questions

OUT=Path('tmp/native-incidence-windows-2026-11-23')
TAG=b'NIcold01'


def golden(answers):
    return caps.encode([sha256(caps.encode(a)).digest() for a in answers])


def cold(case,kind,req,response,maxextra):
    installed=public_config(case,kind)
    qs=read_questions(codec.decode(req))
    tag,certificate,signature,packet=decode(response)
    if tag!=TAG:raise ValueError('different incidence cold protocol')
    source=original_source(kind,installed.trust,installed.original,installed.host,installed.notes,
                           caps.encode([certificate,caps.decode(signature)]))
    if packet[0]==b'NPprior1':
        return predicted.read(source,kind,qs,packet,reader=installed.reader,wasm=installed.wasm,
                              maximum_extra=maxextra)
    engine=direct if packet[0]==b'NPkeys01' else frames
    return engine.read(source,kind,qs,packet,maximum_extra=maxextra)


def reject(method):
    try:method()
    except (ValueError,IndexError):return
    raise AssertionError('invalid native evidence accepted')


def run(case,kind):
    end=144 if case=='go' else 464
    s=build_case(case,end)
    data=PREVIOUS/(case+str(end))
    area=OUT/case/kind;area.mkdir(parents=True,exist_ok=True)
    calendar=[v.size for v in s.views['ordinary'][1:]]
    cert=s.receipts[kind].read_bytes()
    outcomes={}
    for role in ('sparse','all'):
        qs=questions(s,kind,False) if role=='sparse' else s.requests[kind]
        actual=tuple(wanted(s,qs)); expected=golden(actual)
        req=codec.encode(pack_questions(qs))[0]
        (area/(role+'.question')).write_bytes(req)
        best=None;results={}
        for label,engine,style,budget,allcuts in (
            ('native-no-search',direct,'best',0,False),('native-tip-list',direct,'best',16,False),
            ('native-dated-list',direct,'best',16,True),('native-ends',direct,'extrema',0,False),
            ('native-counts',direct,'union',0,False),('frame-no-search',frames,'best',0,False),
            ('frame-list',frames,'best',16,False),('frame-ends',frames,'extrema',0,False)):
            opts=dict(extra=budget,style=style)
            if allcuts:opts['samples']=range(1,len(calendar)+1)
            start=perf_counter()
            packet,construction=engine.build(s,kind,qs,**opts)
            generated=perf_counter()
            received,work=engine.read(s.sources[kind],kind,qs,packet,maximum_extra=budget)
            elapsed=perf_counter()-generated
            assert received==actual
            z,b,_=carriage([TAG,cert,s.signature,packet])
            wire=min((z,b),key=len)
            payload=codec.encode(packet)[0]
            stats=dict(cold_bytes=len(wire),cold_sw=len(z),cold_brotli=len(b),
                       received_body_bytes=len(caps.encode(packet)),warm_sw=len(payload),
                       construction_seconds=generated-start,read_after_source_seconds=elapsed,**construction,**work)
            results[label]=stats
            if best is None or len(wire)<best[0]:
                best=(len(wire),label,wire,budget)
            if label=='native-tip-list' and role=='all':
                wrong=deepcopy(packet)
                if wrong[-1]:
                    tape=bytearray(wrong[-1]);tape[0]^=128;wrong[-1]=bytes(tape)
                    reject(lambda:engine.read(s.sources[kind],kind,qs,wrong,maximum_extra=budget))
                bad=deepcopy(qs);bad[-1][-1]=bytes(32)
                reject(lambda:engine.read(s.sources[kind],kind,bad,packet,maximum_extra=budget))
                if packet[5]:
                    wrong=deepcopy(packet)
                    wrong[5][0][4][0]+=b'x'
                    reject(lambda:engine.read(s.sources[kind],kind,qs,wrong,maximum_extra=budget))
                reject(lambda:engine.read(s.sources[kind],kind,qs,packet,maximum_extra=0))
            if label=='frame-list' and role=='sparse':
                wrong=deepcopy(packet)
                wrong[4].pop()
                reject(lambda:engine.read(s.sources[kind],kind,qs,wrong,maximum_extra=budget))
        for method,budget in ((0,0),(0,16),(1,0),(1,16)):
            label='predict-'+str(method)+'-extra-'+str(budget)
            start=perf_counter()
            packet,construction=predicted.build(s,kind,qs,method=method,extra=budget)
            ready=perf_counter()
            observed,work=predicted.read(s.sources[kind],kind,qs,packet,reader=s.reader,wasm=s.wasm,
                                        maximum_extra=budget)
            dt=perf_counter()-ready
            assert observed==actual
            z,b,_=carriage([TAG,cert,s.signature,packet]);wire=min((z,b),key=len)
            results[label]=dict(cold_bytes=len(wire),cold_sw=len(z),cold_brotli=len(b),
               warm_sw=len(codec.encode(packet)[0]),received_body_bytes=len(caps.encode(packet)),
               construction_seconds=ready-start,read_after_source_seconds=dt,**construction,**work)
            if len(wire)<best[0]:best=(len(wire),label,wire,budget)
            if role=='all' and method==0 and budget==0:
                wrong=deepcopy(packet);wrong[12]=b''
                reject(lambda:predicted.read(s.sources[kind],kind,qs,wrong,reader=s.reader,wasm=s.wasm))
            if role=='sparse' and method==1 and budget==0:
                wrong=deepcopy(packet);wrong[9][0]+=b'X'
                reject(lambda:predicted.read(s.sources[kind],kind,qs,wrong,reader=s.reader,wasm=s.wasm))
        tag=role+'-best'
        out=area/(tag+'.wire');out.write_bytes(best[2])
        command=[sys.executable,Path(__file__).resolve(),case,kind,'--read',area/(role+'.question'),out,'--budget',str(best[3])]
        process=subprocess.run(command,capture_output=True,check=True)
        assert process.stdout==expected
        ordinary=checked(s,kind,qs,native(s,kind,qs),actual)
        old={}
        if kind=='ordinary':
            old=controls(s,data,role,qs,caps.decode(expected))
        path=data/'full-original-controls'/'original-genesis.br11'
        genesis_answers,_=genesis.read(s.trust,kind,calendar,qs,input_payload(path),s.reader,s.wasm,s.notes,
                                           transport_batch=256)
        assert tuple(genesis_answers)==actual
        outcomes[role]=dict(queries=len(qs),outputs=sum(map(len,actual)),best=best[1],
            old_controls=old,raw_genesis_bytes=path.stat().st_size,native_index=ordinary,
            new=results,checked_output_sha256=sha256(expected).hexdigest())
        print(case,kind,role,[(k,z['cold_bytes']) for k,z in results.items()],
              'original',ordinary['response_bytes'],flush=True)
    (area/'checked.json').write_text(json.dumps(dict(case=case,role=kind,end=end,signed=s.sources[kind][2],
        original_receipt_bytes=len(cert),calendar=calendar,outcomes=outcomes),indent=2)+'\n')


def other_sources(case,kind):
    from check_derived_source_cut import unpack
    import covering_history as cv
    import rank_source_windows as carry
    end=144 if case=='go' else 464
    s=build_case(case,end)
    calendar=[v.size for v in s.views['ordinary'][1:]]
    bare=(Path('tmp/large-original-source-2026-11-22')/case/str(end)/'published'/str(len(calendar))/'source.receipt').read_bytes()
    results={}
    for label in ('sparse','all'):
        qs=questions(s,kind,False) if label=='sparse' else s.requests[kind]
        truth=tuple(wanted(s,qs));packet,_=carry.build(s,qs)
        result=checked(s,kind,qs,[b'RCorig01',bare,s.signature,packet],truth)
        if label=='all':
            path=Path('tmp/bidirectional-cover-calendar-2026-11-23')/(case+'-wavelet-'+kind+'.wire')
            ctx,old=unpack(path.read_bytes());seal,journal,signed=caps.decode(ctx)
            z,b,_=carriage([b'NPoldCV1',seal,signed,[journal,old]])
            wire=min((z,b),key=len)
            _,seal,signed,parts=decode(wire);journal,raw=parts
            install=public_config(case,kind)
            image=Path('tmp/history-layout-2026-11-22/cover-approved/covering_history.id').read_text().strip()
            authority=cv.open_source(kind,s.trust,image,bytes.fromhex(install.flat),s.images[kind],s.host,s.notes,
                                     qs,caps.encode([seal,journal,caps.decode(signed)]))
            assert cv.read(kind,authority,qs,raw)==truth
            result['stock_derived_cover_same_envelope']=len(wire)
        results[label]=result
        print(case,kind,label,result,flush=True)
    (OUT/case/kind/'stronger-controls.json').write_text(json.dumps(results,indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=['go','sabre'])
    p.add_argument('kind',choices=['ordinary','grouped'])
    p.add_argument('--read',type=Path,nargs=2)
    p.add_argument('--budget',type=int,default=16)
    p.add_argument('--other-sources',action='store_true')
    a=p.parse_args()
    if a.other_sources:
        other_sources(a.case,a.kind)
    elif a.read:
        values,_=cold(a.case,a.kind,*(v.read_bytes() for v in a.read),a.budget)
        sys.stdout.buffer.write(golden(values))
    else:run(a.case,a.kind)
