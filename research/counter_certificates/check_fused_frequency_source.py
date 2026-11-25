"""Measure one true persistent source and independently verify the emitted historical frequency views."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from build_fused_frequency import AREA,HOST,RUNTIME
from check_causal_cochange_origin import public
from check_ct_certified_service import policy as original_engine
from check_frequency_bank_source import saved
from check_ordered_catalog_cut_source import stock
from check_signed_native_hard import raw_sides
from ct_semantic_index import verified_journal
from external_prefix_caps import decode,encode
import frequency_bank_source as full
import frequency_bank_step as old
import fused_frequency_source as fused
from incidence_query import serve
from multihead_repair_receiver import best_transport
from ordered_catalog_cold_crossover import best
from original_extension_indexes import build_case
from packed_digit_runs import require
from rfc_catalog_query import inclusion_path
from rfc_source_batch import aligned_widths
import shared_window_genesis_head as signed_head
from source_key_classes import Dictionary,partition,source_input


def staged_frequency(ref,e,folder):
    keys=sorted({k for f in ref.frames[:e] for k,_ in f.groups})
    ids={k:i for i,k in enumerate(keys)};n=ref.dates[e-1]
    path=RUNTIME.parent/'recursive-source-2026-11-20'/('source-'+ref.case)/str(e)/'source.receipt'
    authority=verified_journal(HOST,public(ref.case)[1].raw_image.hex(),path)
    require(authority==fused.journal(ref,e)[8:92],'different separately certified original CARRY')
    data=bytearray(b'FQinput1'+public(ref.case)[1].raw_image+pack('>I',len(authority))+authority+pack('>I',len(keys)))
    for k in keys:data.extend(pack('>I',len(k))+k)
    for f in ref.frames[:e]:
        data.extend(pack('>I',f.stop-f.previous));start=f.previous
        for w in aligned_widths(start,f.stop):data.extend(ref.raw.at(f.stop).subroot(start,w));start+=w
        mapped=dict(item for _,rows in f.groups for item in rows);pos=sorted(mapped);rank={p:i for i,p in enumerate(pos)}
        data.extend(pack('>I',len(pos)))
        for p in pos:data.extend(pack('>I',p-f.previous)+mapped[p])
        data.extend(pack('>I',len(f.groups)))
        for k,rows in f.groups:
            data.extend(pack('>II',ids[k],len(rows)))
            for p,_ in rows:data.extend(pack('>I',rank[p]))
    expected=(b'FQsrc001'+public(ref.case)[1].raw_image+ref.policy+sha256(authority).digest()+pack('>I',e)
              +b''.join(v.wire() for v in ref.views[:e]))
    inp=folder/f'{n}-directory.input';inp.write_bytes(data)
    j=folder/f'{n}-directory.journal'
    perf=stock(['execute',full.PROGRAM,inp,j,path],folder,f'directory-{n}',2)
    require(j.read_bytes()==expected,'wrong separate frequency directory')
    return perf


def prepare(case,end):
    ref=fused.original(case,end)
    folder=AREA/(case+str(end));folder.mkdir(exist_ok=True,parents=True)
    target=AREA/'approved'/case/'program.bin'
    origins=RUNTIME.parent/'streaming-source-2026-11-19'/('ct-fork' if case=='sabre' else 'go-fork')
    results=[]
    for e,n in enumerate(ref.dates,1):
        row={'raw_end':n,'occurrences':ref.views[e-1].pin.occurrences,'frequency':{}}
        final=fused.journal(ref,e)
        (folder/f'{n}.expected').write_bytes(final)
        for mode in (0,1,2):
            body=fused.tape([fused.frame(f,mode) for f in ref.frames[:e]])
            input_file=folder/f'{n}-{mode}.input';input_file.write_bytes(body)
            journal=folder/f'{n}-{mode}.journal'
            perf=stock(['execute',target,input_file,journal],folder,f'frequency-{n}-{mode}',2)
            require(journal.read_bytes()==final,'wrong fused original CARRY, raw, frequency Pin or history')
            row['frequency'][mode]=dict(**perf,private_bytes=len(body))
        raw=fused.tape([f.base for f in ref.frames[:e]])
        inp=folder/f'{n}-original.input';inp.write_bytes(raw)
        journal=folder/f'{n}-original.journal'
        row['original_source']=stock(['execute',origins/'checkpoint-fork.compact.bin',inp,journal],folder,f'original-{n}',2)
        require(journal.read_bytes()==final[8:92],'unchanged source guest produced a different real policy result')
        if case=='sabre':
            existing=RUNTIME.parent/'recursive-source-2026-11-20/ct-catalogue-source/checkpoint-catalogue.compact.bin'
            j=folder/f'{n}-prior-fused.journal'
            row['prior_fused_epoch_catalogue']=stock(['execute',existing,inp,j],folder,f'prior-fused-{n}',2)
            require(j.read_bytes().startswith(b'CPSCAT01'+final[8:92]) and len(j.read_bytes())==209,
                    'older fused catalogue did not bind the same native CARRY')
        row['separate_frequency']=staged_frequency(ref,e,folder)
        results.append(row)
    saved(folder/'execution.json',results)
    print(case,[(r['raw_end'],[s['user_cycles'] for s in r['frequency'].values()],r['original_source']['user_cycles']) for r in results],flush=True)


def universal():
    trace=fused.original('sabre',16);records=trace.records;dates=trace.dates
    _,_,_,driver,_=public('sabre')
    policy_file=RUNTIME.parent/'full-vm-prefix-2026-11-21/counter.wasm'
    policy=sha256(policy_file.read_bytes()).digest()
    with original_engine(driver,policy_file,policy) as vm:
        labels=[group for body in records for group in vm([body])]
    reset=[]
    for a,b in zip([0,*dates[:-1]],dates,strict=True):
        with original_engine(driver,policy_file,policy) as vm:reset.extend(group for row in records[a:b] for group in vm([row]))
    require(reset!=labels,'stateful counter did not expose an unauthorized restart')
    good=fused.fixture('counter',records,labels,dates,policy)
    bad=fused.fixture('reset',records,reset,dates,policy)
    folder=AREA/'universal';folder.mkdir(exist_ok=True,parents=True)
    program=AREA/'approved/wasmi/program.bin';w=policy_file.read_bytes()
    fees={}
    for mode in (0,1,2):
        tape=fused.tape([fused.frame(f,mode,w if i==0 else None) for i,f in enumerate(good.frames)])
        p=folder/f'{mode}.input';p.write_bytes(tape);j=folder/f'{mode}.journal'
        fees[mode]=stock(['execute',program,p,j],folder,'wasmi-'+str(mode),2)
        require(j.read_bytes()==fused.journal(good,len(dates)),'universal machine lost genuine mutable Wasm state')
    p=folder/'reset.input'
    p.write_bytes(fused.tape([fused.frame(f,2,w if i==0 else None) for i,f in enumerate(bad.frames)]))
    # This counter's reset permutes the row labels but leaves the suggested
    # class dictionary usable. The actual VM still produces the persistent
    # truth. The wrong reset oracle's claimed journal must differ.
    stock(['execute',program,p,folder/'reset.journal'],folder,'reset-advice',2)
    require((folder/'reset.journal').read_bytes()==fused.journal(good,len(dates))!=fused.journal(bad,len(dates)),
            'advice substituted a reset for the approved persistent mapper')
    saved(folder/'report.json',{'policy':policy.hex(),'image':(AREA/'approved/wasmi/source.id').read_text().strip(),
                               'differing_rows_after_restarts':sum(set(a)!=set(b) for a,b in zip(labels,reset,strict=True)),
                               'source_is_separate_registered_stateful_counter':True,'fees':fees})
    print('wasmi',[(k,v['user_cycles']) for k,v in fees.items()],flush=True)


def real_interpreted(case,end):
    ref=fused.original(case,end)
    _,trust,wasm,_,_=public(case)
    w=wasm.read_bytes();directory=AREA/('interpreted-'+case+str(end));directory.mkdir(exist_ok=True)
    stream=directory/'input';j=directory/'journal'
    stream.write_bytes(fused.tape([fused.frame(f,2,w if i==0 else None) for i,f in enumerate(ref.frames)]))
    stats=stock(['execute',AREA/'approved/wasmi/program.bin',stream,j],directory,'execute',2)
    require(j.read_bytes()==fused.journal(ref,len(ref.frames)),'actual interpreted origin differs from old standard proofs')
    saved(directory/'execution.json',dict(mode='actual original approved WASM in universal zkVM, one persistent instance',
          image=(AREA/'approved/wasmi/source.id').read_text().strip(),policy=trust.policy.hex(),program_bytes=len(w),
          private_bytes=stream.stat().st_size,stats=stats,same_native_as_compiled=True))


def negatives():
    ref=fused.original('sabre',16);folder=AREA/'sabre16';official=AREA/'approved/sabre/program.bin'
    a,b=ref.frames;good=[fused.frame(v,2) for v in ref.frames]
    fake=Dictionary(a.dictionary.keys,tuple(0 for _ in a.dictionary.keys))
    missing=Dictionary(a.dictionary.keys[1:],tuple(range(len(a.dictionary.keys)-1)))
    tests={'misses-real-name':[source_input(0,a.rows,missing)+bytes([2])+a.side,good[1]],
           'false-incidence-class':[source_input(0,a.rows,fake)+bytes([2])+a.side,good[1]],
           'invalid-post-mode':[a.base+b'\xff'+a.side,good[1]],
           'wrong-previous-birth-cut':[good[0],good[1][:-1]+bytes([good[1][-1]^1])],
           'different-start':[good[0],good[1][:8]+bytes(8)+good[1][16:]],
           'surplus-disclosure':[good[0],good[1]+b'!']}
    for label,frames in tests.items():
        p=folder/(label+'.bad');p.write_bytes(fused.tape(frames))
        stock(['execute',official,p,folder/(label+'.rejected')],folder,'reject-'+label,2,success=False)
    # An untrusted provider can input different legitimate raw data. Only the
    # external STH decides whether those data are the protected original.
    ix=next((i,j) for i in range(len(b.rows)) for j in range(i+1,len(b.rows))
            if b.rows[i]!=b.rows[j] and set(b.labels[i])==set(b.labels[j]))
    i,j=ix
    altered=list(b.rows);altered[i],altered[j]=altered[j],altered[i]
    frames=[good[0],source_input(b.previous,altered,b.dictionary)+bytes([2])+b.side]
    p=folder/'different-real-raw.input';p.write_bytes(fused.tape(frames))
    out=folder/'different-real-raw.journal'
    stock(['execute',official,p,out],folder,'different-raw',2)
    e,v,_=fused.parse(out.read_bytes(),ref.policy)
    require(e==2 and v.raw!=ref.views[-1].raw,'different proposed raw prefix preserved old signed root')
    saved(folder/'source-negatives.json',dict(guest_rejections=list(tests),changed_raw_coordinates=[8+i,8+j],
          actual_other_raw_root=v.raw.hex(),required_original_raw_root=ref.views[-1].raw.hex()))


def detached(qs,packet,accept=True,compressed=False):
    with TemporaryDirectory() as tmp:
        f=Path(tmp)/'q';f.write_bytes(encode(qs))
        cmd=[sys.executable,Path(fused.__file__).resolve(),'sabre',f]+(['--transport'] if compressed else [])
        p=subprocess.run(cmd,input=packet if compressed else encode(packet),capture_output=True)
    require((p.returncode==0)==accept,'wrong independent fused result '+p.stderr.decode(errors='replace')[-320:])
    return decode(p.stdout) if accept else None


def verify():
    ref=fused.original('sabre',16);folder=AREA/'sabre16';seal=folder/'spans/receipt'
    image=(AREA/'approved/sabre/source.id').read_text().strip()
    require(verified_journal(HOST,image,seal)==fused.journal(ref,2),'wrong standalone fused claim')
    db=build_case('sabre',464)
    tr=db.trust;link=signed_head.prove(tr.origin,db.signature,db.tree,16,public('sabre')[-1],digest_only=True)
    external,_=signed_head.read_digest(tr.origin,16,ref.views[-1].raw,link,public('sabre')[-1])
    names=sorted({k for groups in ref.labels for k in groups}|{b'!!fused-absent!!'})
    qs,opens,out=[],[],[]
    example=None
    for e,(snap,v) in enumerate(zip(ref.snaps,ref.views,strict=True),1):
        t=v.size
        for k in names:
            for lo in range(t+1):
                for hi in range(lo,t+1):
                    for last in (False,True):
                        strict=(lo+hi+last)%2==0
                        q=[e,t,v.raw,k,lo,hi,last,strict]
                        proof,ps=serve(ref.owner,snap,t,k,lo,hi,latest=last)
                        expected=[i for i in range(lo,hi) if k in ref.labels[i]]
                        require(ps==(expected[-1:] if last else expected),'different semantic query result')
                        bodies=[ref.records[i] for i in ps]
                        side=raw_sides(SimpleNamespace(n=t,root=v.raw,subroot=ref.raw.at(t).subroot),ps,ref.records) if strict and ps else b''
                        hist=b''.join(inclusion_path(ref.history.at(2),e-1)) if e<2 else b''
                        opening=[v.wire() if e<2 else None,hist,proof,bodies,side]
                        qs.append(q);opens.append(opening);out.append([[p,b] for p,b in zip(ps,bodies,strict=True)])
                        if e<2 and ps and strict and example is None:example=q,opening
    cert=seal.read_bytes()
    require(detached(qs,[b'DFQserve',cert,link,opens])==[external,out],'cold fused corpus or history differed')
    q,one=example;negative=[]
    for what in ('wrong-date','wrong-raw-pin','history','native','raw','signature','old-CARRY-as-fused'):
        ask,item,signature,receipt=deepcopy(q),deepcopy(one),deepcopy(link),cert
        if what=='wrong-date':ask[0]+=1
        elif what=='wrong-raw-pin':ask[2]=bytes(32)
        elif what=='history':item[1]+=bytes(32)
        elif what=='native':item[2]=item[2][:-1]
        elif what=='raw':item[3][0]+=b'!'
        elif what=='signature':signature[0][3]=signature[0][3][:-1]+bytes([signature[0][3][-1]^1])
        else:receipt=old.original_receipt('sabre',2).read_bytes()
        detached([ask],[b'DFQserve',receipt,signature,[item]],False);negative.append(what)
    compressed=best_transport(cert)[0];cold=[]
    for e,(snap,v) in enumerate(zip(ref.snaps,ref.views,strict=True),1):
        key=max(names,key=lambda k:sum(k in row for row in ref.labels[:v.size]))
        proof,ps=serve(ref.owner,snap,v.size,key,0,v.size)
        bodies=[ref.records[i] for i in ps];path=b''.join(inclusion_path(ref.history.at(2),e-1)) if e<2 else b''
        q=[e,v.size,v.raw,key,0,v.size,False];op=[v.wire() if e<2 else None,path,proof,bodies,b'']
        data,codec=best([b'DFQserve',cert,link,[op]],compressed)
        require(detached(q,data,compressed=True)==[external,[[[p,b] for p,b in zip(ps,bodies,strict=True)]]],
                'complete cold original query mismatch')
        cold.append(dict(end=v.size,returned=len(ps),bytes=len(data),codec=codec,public_request_bytes=len(encode(q))))
    saved(folder/'verified.json',dict(image=image,receipt_bytes=len(cert),receipt_sha256=sha256(cert).hexdigest(),
         independent_external_signed_size=external,journal_sha256=sha256(fused.journal(ref,2)).hexdigest(),
         queries=len(qs),strict=sum(q[-1] for q in qs),negative=negative,original_receipt_assumptions=0,cold=cold))
    print('independently verified',len(qs),external,flush=True)


if __name__=='__main__':
    if sys.argv[1]=='execute':prepare(sys.argv[2],int(sys.argv[3]))
    elif sys.argv[1]=='universal':universal()
    elif sys.argv[1]=='interpreted':real_interpreted(sys.argv[2],int(sys.argv[3]))
    elif sys.argv[1]=='negatives':negatives()
    elif sys.argv[1]=='verify':verify()
    else:raise ValueError('expected execute, universal, or verify')
