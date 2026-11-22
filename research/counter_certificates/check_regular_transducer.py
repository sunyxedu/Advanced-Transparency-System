"""Real signed history and absorbing-state comparisons for the canonical registered transducer class."""

import argparse
from base64 import b64decode
from hashlib import sha256
import json
import os
from pathlib import Path
from random import Random
import struct
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter
from types import SimpleNamespace

import binary_historical_control as binary
from check_ct_certified_service import policy
from check_shared_window_genesis import config
from check_signed_projection import load
import checkpoint_manifest as manifest
from ct_cold_disclosure import TreeHash
from detached_graph_read import Trust
import external_prefix_caps as caps
from fork_checkpoint import append,EMPTY_CHAIN
from packed_digit_runs import require
from rank_page_cover import Directory
from regular_transducer_source import HOST, module, project, token_policy
import scaled_go_trace_service as queries
import shared_manifest_source as source
import shared_window_codec as codec
from shared_window_service import pack_questions, read_questions
import shared_window_genesis as raw_replay
import shared_window_genesis_head as signed_raw


APPROVED_IMAGE='71dd805b1114ce3665402795e0afa4dc9dd490a9afcc34b346c87382302cca3f'


def inputs(out):
    info=json.loads((out/'regular-source.json').read_bytes());p=sha256(module(*token_policy())).digest()
    image=APPROVED_IMAGE;_,old,_,_,_,go=config('go')
    require(info['registered_wasm']==p.hex() and (out/'regular_source.id').read_text().strip()==image,
            'different externally approved registered program or source image')
    # The new source has its own policy and proof image. Old native BI states certify the earlier policy only.
    trust=Trust(old.origin,p,EMPTY_CHAIN,bytes.fromhex(image),old.bits,image,(None,None,2))
    return trust,go,info


def make_queries(out):
    trust,go,info=inputs(out);rows=caps.decode((out/'regular-raw').read_bytes());labels=caps.decode((out/'regular-labels').read_bytes())
    public=info['public_calendar'];tree=Directory(TreeHash,True)
    for row in rows:tree.append_leaf(TreeHash.leaf(row))
    bank=binary.Archive(trust.rules(),trust,tree,rows);chain=EMPTY_CHAIN;first=0
    for end in public:
        m,_=manifest.make(trust.policy,first,rows[first:end],labels[first:end]);j=m.statement();after=append(chain,j)
        bank.append(SimpleNamespace(before=chain,after=after,journal=j),rows[first:end],labels[first:end]);chain=after;first=end
    expected=(out/'expected').read_bytes();require(expected[-32:]==chain,'incorrect derived transducer chronology')
    views={i:x.state for i,x in enumerate(bank.states)}
    where={}
    for i,ls in enumerate(labels):
        for k in set(ls):where.setdefault(k,[]).append(i)
    names=sorted(where);keys=sorted({b'not-emitted.example',names[0],names[-1],names[len(names)//3],max(names,key=lambda k:len(where[k]))})
    qs=[]
    for i,state in views.items():
        for n in sorted({0,state.size//2,max(0,state.size-1),state.size,*[p for p in (1,7,19,127) if p<=state.size]}):
            for lo,hi in sorted({(0,n),(n//2,n),(n,n)}):
                for k in keys:
                    for latest in (False,True):qs.append([i,n,tree.at(n).root,k,lo,hi,latest,state.mapping])
    answers=queries.truth(where,rows,qs);expected=[sha256(caps.encode(a)).digest() for a in answers]
    body=queries.emit(bank,views,tree,rows,where,qs,'hull-tip')
    require(queries.answer(views,qs,body)==answers,'different historical original source results')
    (out/'query.request').write_bytes(codec.encode(pack_questions(qs))[0]);(out/'query.golden').write_bytes(caps.encode(expected))
    (out/'query.body').write_bytes(codec.encode(body)[0]);(out/'query.roles').write_text(json.dumps(dict(requests=len(qs),
         distinct_keys=len(keys),including_absence=keys.count(b'not-emitted.example'),returned_bytes=sum(len(v) for a in answers for _,v in a),
         actually_original_raw_pins=[v.raw.hex() for v in list(views.values())[:4]],derived_new_policy_maps=[s.mapping.hex() for s in views.values()]),indent=2)+'\n')
    return len(qs)


def receive(out,packet,qs):
    trust,go,_=inputs(out);receipt,signed,manifests,body=codec.decode(packet)
    with TemporaryDirectory() as tmp:
        f=Path(tmp)/'receipt';f.write_bytes(receipt)
        result=source.verify(trust,f,HOST,signed,manifests,go)
    views=dict(enumerate(result.binary_views))
    return queries.answer(views,qs,body),result.binary[2]


def deliver(out):
    trust,_,info=inputs(out);sig,m=caps.decode((out/'source-bridge').read_bytes());body=codec.decode((out/'query.body').read_bytes())
    receipt=(out/'source.receipt').read_bytes();packet,options=codec.encode([receipt,sig,m,body]);(out/'source-full-cold').write_bytes(packet)
    qs=read_questions(codec.decode((out/'query.request').read_bytes()));gold=caps.decode((out/'query.golden').read_bytes())
    answers,n=receive(out,packet,qs);require([sha256(caps.encode(v)).digest() for v in answers]==gold,'incorrect original signed result')
    failures=[]
    def reject(tag,operation):
        try:operation()
        except (ValueError,RuntimeError,subprocess.CalledProcessError):failures.append(tag)
        else:raise AssertionError('accepted '+tag)
    def changed(raw):return raw[:-1]+bytes([raw[-1]^1])
    reject('altered-real-receipt',lambda:receive(out,codec.encode([changed(receipt),sig,m,body])[0],qs))
    reject('altered-authenticated-group',lambda:receive(out,codec.encode([receipt,sig,changed(m),body])[0],qs))
    wrong=[*qs[0]];wrong[2]=changed(wrong[2]);reject('altered-original-raw-cut',lambda:receive(out,packet,[wrong,*qs[1:]]))
    store,legacy,_,_,_,go=config('go')
    reject('replacing-legacy-Go-policy-id',lambda:source.authenticate(Trust(legacy.origin,legacy.policy,EMPTY_CHAIN,
                trust.raw_image,legacy.bits,trust.image,(None,None,2)),out/'source.receipt',HOST))
    result=dict(registered_policy=trust.policy.hex(),guest=trust.raw_image.hex(),original_signed_size=n,records=info['raw_cut'],
                queries=len(qs),complete_cold=len(packet),source_receipt_bytes=len(receipt),query_only_bytes=(out/'query.body').stat().st_size,
                original_request_bytes=(out/'query.request').stat().st_size,transport_options=options,security_backend='actual stock RISC Zero succinct verification',
                rejections=failures)
    (out/'verified-service.json').write_text(json.dumps(result,indent=2)+'\n');return result


def equivalence(out):
    _,_,_,_,reader,_=config('go');rng=Random(227139);count=0
    with TemporaryDirectory() as path:
        wasm=Path(path)/'registered.wasm'
        checked_guests=0
        for n in (1,2,3,5,8,64):
            accept=bytes(rng.randrange(2) for _ in range(n));t=bytearray()
            for s in range(n):
                for b in range(256):t.extend((rng.randrange(n),rng.randrange(3)))
            if n==1:accept=bytes([1]);t=bytearray(bytes((0,2))*256)
            w=module(accept,t);wasm.write_bytes(w);sequences=[b'',b'a',b'A'*1024,b'A'*1025,b' ',bytes(range(256)),*[rng.randbytes(rng.randrange(0,84)) for _ in range(120)]]
            with policy(reader,wasm,sha256(w).digest()) as actual:
                for material in (sequences,list(reversed(sequences))):
                    require(actual(material)==[project(v,accept,t) for v in material],'different generic registered semantics')
                    count+=len(material)
            # Independently challenge both RV guests on a different actual table, including the 64-state endpoint.
            selected=sequences[:5]+sequences[-9:];pid=sha256(w).digest()
            m,_=manifest.make(pid,0,selected,[project(v,accept,t) for v in selected])
            frame=manifest.raw_input(0,selected);tail=struct.pack('<II',1,len(frame))+frame
            expected=b'CPCARRY1'+pid+struct.pack('>QI',len(selected),1)+append(EMPTY_CHAIN,m.statement())
            env=dict(os.environ,RISC0_DEV_MODE='0',RISC0_SERVER_PATH=str((HOST.parents[2]/'sdk/r0vm').resolve()))
            for vm,data in [('regular_source',b'RGtrace1'+bytes([n])+accept+t+tail),('reference',b'RGref001'+struct.pack('<I',len(w))+w+tail)]:
                f=Path(path)/'job';j=Path(path)/'journal';f.write_bytes(data)
                subprocess.run([HOST,'execute',out/(vm+'.bin'),f,j],env=env,capture_output=True,check=True)
                require(j.read_bytes()==expected,'different accepted original Wasm journal on an arbitrary validated table')
                checked_guests+=1
        accept,t=token_policy();w=module(accept,t);wasm.write_bytes(w)
        with policy(reader,wasm,sha256(w).digest()) as actual:
            big=b'large '+bytes((4<<20)-12-7)+b'x';require(actual([big,b'next'])==[project(big,accept,t),project(b'next',accept,t)],'slab limit or stale scratch')
    state=dict(tested_real_WASM_calls=count+2,matched_actual_RV32_executions=checked_guests,states=64,maximum_singleton_raw_bytes=(4<<20)-12)
    (out/'equivalence-tests.json').write_text(json.dumps(state)+'\n');return state


def raw_control(out):
    trust,go,info=inputs(out);rows=caps.decode((out/'regular-raw').read_bytes());qs=read_questions(codec.decode((out/'query.request').read_bytes()))
    golden=caps.decode((out/'query.golden').read_bytes());store,_,_,_,reader,_=config('go')
    real=Path('tmp/checkpoint-boundaries-2026-11-19/go49152.json')
    tree=Directory(TreeHash,True)
    for v in json.loads(real.read_bytes())['Texts']:tree.append_leaf(TreeHash.leaf(b64decode(v,validate=True)))
    signed=signed_raw.prove(trust.origin,load(store,'signed-head'),tree,len(rows),go)
    result={}
    for name,code in (('installed',None),('fetched',(out/'policy.wasm').read_bytes())):
        blob,tariff=raw_replay.pack(signed,rows,code);start=perf_counter()
        answer,work=raw_replay.read(trust,'ordinary',info['public_calendar'],qs,blob,reader,out/'policy.wasm' if code is None else None,
                                    go,transport_batch=256)
        elapsed=perf_counter()-start
        require([sha256(caps.encode(r)).digest() for r in answer]==golden,'different true baseline for the registered policy')
        (out/(name+'-regular-raw.wire')).write_bytes(blob)
        result[name]=dict(bytes=len(blob),verify_seconds=elapsed,work=work,tariff=tariff)
    (out/'regular-direct.json').write_text(json.dumps(result,indent=2)+'\n');return result


if __name__=='__main__':
    cases={'queries':make_queries,'deliver':deliver,'equivalence':equivalence,'raw':raw_control}
    cli=argparse.ArgumentParser();cli.add_argument('mode',choices=cases);cli.add_argument('out',type=Path);a=cli.parse_args();print(cases[a.mode](a.out))
