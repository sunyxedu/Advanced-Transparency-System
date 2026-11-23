"""Validate scoped raw recovery separately from actual original RFC/BI/BG2 replay."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

from check_shared_window_genesis import config as public_origin
from check_shared_window_service import open128,wanted
import external_prefix_caps as caps
from packed_digit_runs import require
from public_repair_service import wire,unwire
import shared_window_genesis as genesis
import shared_window_genesis_head as signed
from shared_window_service import release
import signed_laminar_payload as lw


DEFAULT=Path('tmp/signed-laminar-repair-2026-11-23')


def defects(n):
    h=n//2
    return [([0,h-1],[]),([],[h//2]),([1],[]),([h+1],[])]


def case_data(case):
    """Exactly the original first-issued epoch and the four independent local observers."""
    s=open128(case)
    n=release('ordinary',s.views['ordinary'][1])[0]
    raw=list(s.raw[:n]);labels=s.labels[:n]
    ds=lw.audiences(n);damaged=defects(n);caches=[]
    for d,(erased,wrong) in zip(ds,damaged,strict=True):
        local=list(raw[d.lo:d.hi])
        for p in erased:local[p-d.lo]=None
        for p in wrong:
            v=local[p-d.lo]
            local[p-d.lo]=v[:-1]+bytes([v[-1]^1]) if v else b'x'
        caches.append(local)
    counts={}
    for ks in labels:
        for k in set(ks):counts[k]=counts.get(k,0)+1
    absent=b'unregistered-laminar-original-test'
    assert absent not in counts
    names=[absent]
    if counts:
        names.extend(dict.fromkeys([min(counts,key=lambda k:(-counts[k],k)),min(counts,key=lambda k:(counts[k],k))]))
    asks={};gold={};h=n//2
    for kind in ('ordinary','grouped'):
        zero,first=s.views[kind][:2]
        _,raw0,aux0=release(kind,zero);_,rawn,auxn=release(kind,first)
        req=[[0,0,raw0,absent,0,0,False,aux0]]
        for k in names:
            for stop,lo,hi in ((n,0,n),(n,h,n),(h,0,h)):
                for latest in (False,True):
                    req.append([1,stop,s.tree.at(stop).root,k,lo,hi,latest,auxn])
        asks[kind]=req;gold[kind]=wanted(s,req)
    signal=signed.prove(s.trust.origin,s.signature,s.tree,n,s.notes)
    return SimpleNamespace(source=s,case=case,n=n,rows=raw,labels=labels,demands=ds,caches=caches,
                           defects=damaged,questions=asks,expected=gold,signal=signal,calendar=[n])


def only_window(cache_packet,repair):
    tag,n,idx,cache=caps.decode(cache_packet)
    require(tag==b'LWcache01' and type(cache) is list,'unbound receiver cache')
    packet=unwire(repair)
    require(packet[0][1]==n,'incorrect source size in correction')
    return lw.recover(packet,idx,cache)


def partial_source(data,idx):
    d=data.demands[idx]
    return [b'LWside001',data.n,d.lo,d.hi,genesis.record_tape(data.rows[:d.lo],1),genesis.record_tape(data.rows[d.hi:],1)]


def native_answers(case,idx,rows,side,authority,reqs):
    _,trust,_,wasm,vm,go=public_origin(case)
    tag,n,lo,hi,before,after=side
    require(tag==b'LWside001' and (lo,hi)==lw.audiences(n)[idx].interval and len(rows)==hi-lo,
            'wrong appended source context')
    tag,dates,signal=authority
    require(tag==b'LWauth001' and dates==[n],'incorrect original authority')
    all_rows=genesis.records(before,1,lo)+rows+genesis.records(after,1,n-hi)
    answers={}
    for kind in ('ordinary','grouped'):
        out,work=genesis.read_rows(trust,kind,dates,reqs[kind],signal,all_rows,vm,wasm,go,transport_batch=256)
        answers[kind]=dict(sha256=sha256(caps.encode(out)).hexdigest(),requests=len(out),outputs=sum(map(len,out)),
                           signed_size=work['external_signed_size'],raw_replayed=len(all_rows))
    return answers


def raw_cache_packet(n,idx,cache):
    return caps.encode([b'LWcache01',n,idx,cache])


def control_literals(data):
    all_bad=sorted({p for holes,wrong in data.defects for p in (*holes,*wrong)})
    union=wire([b'LWbytes01',all_bad,[data.rows[i] for i in all_bad]])
    individual=[];checks=0
    for idx,(holes,wrong) in enumerate(data.defects):
        d=data.demands[idx];cached=data.caches[idx]
        # Locations of declared holes are already present in the private cache;
        # the personalized server must explicitly identify any unknown mistakes.
        points=sorted([*holes,*wrong])
        target=wire([b'LWbytes02',wrong,[data.rows[p] for p in points]])
        tag,unknown,updates=unwire(target)
        known=[d.lo+i for i,v in enumerate(cached) if v is None]
        order=sorted([*known,*unknown]);assert tag==b'LWbytes02' and len(order)==len(updates)
        fixed=list(cached)
        for p,v in zip(order,updates,strict=True):fixed[p-d.lo]=v
        assert fixed==data.rows[d.lo:d.hi]
        tag,indices,updates=unwire(union);fixed=list(cached)
        for p,v in zip(indices,updates,strict=True):
            if d.lo<=p<d.hi:fixed[p-d.lo]=v
        assert fixed==data.rows[d.lo:d.hi]
        individual.append(target);checks+=2
    return union,individual,checks


def run(case,root):
    data=case_data(case);n=data.n
    folder=root/case;folder.mkdir(parents=True,exist_ok=True)
    authority=[b'LWauth001',data.calendar,data.signal]
    (folder/'authority').write_bytes(wire(authority))
    (folder/'requests').write_bytes(caps.encode(data.questions))
    expected={k:sha256(caps.encode(v)).hexdigest() for k,v in data.expected.items()}
    for i,cache in enumerate(data.caches):
        (folder/f'{i}.cache').write_bytes(raw_cache_packet(n,i,cache))
        (folder/f'{i}.side').write_bytes(wire(partial_source(data,i)))
    direct,individual,controls=control_literals(data)
    (folder/'tailored-union').write_bytes(direct)
    # In particular no supplemental replays are assumed free in the price.
    allraw,allstats=genesis.pack(data.signal,data.rows,None)
    rawbytes=wire([b'LWbytes03',data.rows])
    full={}
    for k,q in data.questions.items():
        answers,_=genesis.read(data.source.trust,k,[n],q,allraw,data.source.reader,data.source.wasm,data.source.notes,
                                transport_batch=256)
        assert sha256(caps.encode(answers)).hexdigest()==expected[k]
        full[k]=len(answers)
    layouts={}
    for kind in lw.LAYOUTS:
        packet=lw.encode(data.rows,kind)
        shared=wire(packet);(folder/(kind+'.sheet')).write_bytes(shared)
        matrices=lw.explicit_map(n,kind);checked=lw.public_map(n,kind)
        for (lo,hi,codec),descrip in zip(checked,matrices,strict=True):
            # Re-import a wire spelling of every scalar and recheck the advertised
            # local ranks. Formula-generated and explicit formats give the same rows.
            from laminar_window_repair import Codec
            _,rs=caps.decode(caps.encode(descrip))
            copied=Codec(codec.plan,codec.prime,[v[1] for v in rs])
            assert copied.rows==codec.rows
        receipts=[];sliced=[]
        for i,d in enumerate(data.demands):
            cached=(folder/f'{i}.cache').read_bytes()
            personal=wire(lw.slice_for(packet,i))
            assert only_window(cached,personal)==data.rows[d.lo:d.hi]
            sliced.append(len(personal))
            cmd=[sys.executable,__file__,'window',case,str(i),'--layout',kind,'--root',str(root)]
            recovered=caps.decode(subprocess.run(cmd,capture_output=True,check=True).stdout)
            assert recovered==data.rows[d.lo:d.hi]
            (folder/f'{kind}-{i}.recovered').write_bytes(caps.encode(recovered))
            cmd[2]='origin'
            result=json.loads(subprocess.run(cmd,capture_output=True,check=True).stdout)
            assert {key:v['sha256'] for key,v in result.items()}==expected
            assert all(v['signed_size']==data.source.sources['ordinary'][2] for v in result.values())
            receipts.append(result)
        banks=packet[1];sideinfo=[];whole=[]
        for i,d in enumerate(data.demands):
            side=partial_source(data,i)
            sides=[side] if d.lo or d.hi<n else []
            sideinfo.append(dict(clean_before_bytes=sum(map(len,data.rows[:d.lo])),clean_after_bytes=sum(map(len,data.rows[d.hi:])),
                                 complete_separate_side_wire=len(wire(side)),before_wire=len(wire(data.rows[:d.lo])),
                                 after_wire=len(wire(data.rows[d.hi:])),combined_side_plus_shared=len(wire([authority,packet,side])),
                                 separate_wire_sum=len(wire(authority))+len(shared)+len(wire(side)),
                                 implicit_empty_side_plus_shared=len(wire([authority,packet,*sides])),
                                 implicit_empty_side_bytes=len(wire(side)) if sides else 0))
            whole.append(len(wire([authority,lw.slice_for(packet,i),side])))
        layouts[kind]=dict(field_rows=sum(len(x.rows) for _,_,x in checked),
                clique=list(checked[0][2].plan.clique()) if kind=='joint' else None,
                field_words=sum(sum(len(row)//8 for row in rows) for _,rows in banks),
                record_frames=[m for m,_ in banks],fields_per_frame=[lw.ncolumns(m) for m,_ in banks],
                raw_common_object=len(caps.encode(packet)),compressed_common_bytes=len(shared),
                equal_padding_common_bytes=len(wire(lw.encode(data.rows,kind,uniform_width=True))),
                independent_subscription_bytes=sliced,public_formula_header_bytes=len(caps.encode(packet[0])),
                explicit_matrix_bytes=len(caps.encode(matrices)),sheet_plus_explicit_matrix_bytes=len(wire([packet,matrices])),
                native_results=receipts,side=sideinfo,matched_whole_personal=whole)
    from copy import deepcopy
    rejected={}
    for what in ('outside-source','raw-pin','ordinary-pin','grouped-pin','wrong-local-scope'):
        i=3
        side=partial_source(data,i)
        d=data.demands[i]
        q=deepcopy(data.questions)
        if what=='outside-source':
            vals=genesis.records(side[4],1,d.lo);vals[0]+=b'!'
            side[4]=genesis.record_tape(vals,1)
        elif what!='wrong-local-scope':
            kind='grouped' if what=='grouped-pin' else 'ordinary'
            for r in q[kind]:
                if (r[1]==n if what=='raw-pin' else r[0]==1):r[2 if what=='raw-pin' else 7]=bytes(32)
        try:
            if what=='wrong-local-scope':
                only_window(raw_cache_packet(n,i,data.rows),wire(lw.encode(data.rows,'joint')))
            else:native_answers(case,i,data.rows[d.lo:d.hi],side,authority,q)
        except ValueError as error:rejected[what]=str(error)
        else:raise AssertionError('accepted '+what)
    literal_whole=[]
    for i,d in enumerate(data.demands):
        sides=[partial_source(data,i)] if d.lo or d.hi<n else []
        literal_whole.append(dict(tailored_current=len(wire([authority,unwire(individual[i]),*sides])),
                                  tailored_common_union=len(wire([authority,unwire(direct),*sides]))))
    result=dict(case=case,source_size=n,source_bytes=sum(map(len,data.rows)),signed_head=data.source.sources['ordinary'][2],
        prior_existing_receipt_sha256={k:sha256(v.read_bytes()).hexdigest() for k,v in data.source.receipts.items()},
        genuine_first_raw_root=data.source.tree.at(n).root.hex(),authority_wire=len(wire(authority)),
        requests_wire=len(caps.encode(data.questions)),defects=data.defects,expected=expected,layouts=layouts,
        whole_original_bytes_only=len(rawbytes),whole_original_plus_signed_native=len(allraw),
        verified_full_replay_roles=full,omniscient_union_bytes=len(direct),omniscient_per_user=list(map(len,individual)),
        literal_whole=literal_whole,verified_literal_repairs=controls,negative_controls=rejected)
    (folder/'checked.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation',choices=('run','window','origin'));parser.add_argument('case',choices=('go','sabre'))
    parser.add_argument('idx',nargs='?',type=int);parser.add_argument('--layout',choices=lw.LAYOUTS)
    parser.add_argument('--root',type=Path,default=DEFAULT);v=parser.parse_args()
    path=v.root/v.case
    if v.operation=='window':
        sys.stdout.buffer.write(caps.encode(only_window((path/f'{v.idx}.cache').read_bytes(),(path/(v.layout+'.sheet')).read_bytes())))
    elif v.operation=='origin':
        answer=native_answers(v.case,v.idx,caps.decode((path/f'{v.layout}-{v.idx}.recovered').read_bytes()),
            unwire((path/f'{v.idx}.side').read_bytes()),unwire((path/'authority').read_bytes()),caps.decode((path/'requests').read_bytes()))
        print(json.dumps(answer))
    else:
        out=run(v.case,v.root)
        print(v.case,{k:(m['field_words'],m['compressed_common_bytes']) for k,m in out['layouts'].items()})
