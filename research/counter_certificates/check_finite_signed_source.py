"""Check selective source witnesses on signed raw heads and separately test the unchanged legacy issuer query scope."""

import argparse
from bisect import bisect_left
from collections import Counter,defaultdict
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from time import perf_counter_ns

from check_ct_certified_service import policy
from check_finite_window_disclosure import pair_machine,execute,answers
from check_shared_native_histories import obtain
from check_shared_window_genesis import config
from check_shared_window_service import wanted
import checkpoint_service
import compact_checkpoint_query as compact
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
import external_prefix_caps as caps
import finite_window_disclosure as fw
from packed_digit_runs import require
from public_repair_service import wire,unwire
from rank_page_cover import Directory,split_size
from rfc_catalog_query import consistency_path,verify_consistency
import shared_window_genesis as genesis
import shared_window_genesis_head as signed
from shared_window_service import release

ROOT=Path('tmp/finite-window-disclosure-2026-11-23')


def contour(source,raw,opened):
    n=len(raw);positions=sorted(opened);out=bytearray()
    def write(a,w):
        i=bisect_left(positions,a)
        if i==len(positions) or positions[i]>=a+w:
            out.extend(b'H')
            if w!=n:out.extend(source.subroot(a,w))
        elif w==1:
            v=raw[a];out.extend(b'L'+varint(len(v))+v)
        else:
            out.extend(b'B');l=split_size(w);write(a,l);write(a+l,w-l)
    write(0,n)
    return bytes(out)


def finite_read(case,ask,packet):
    _,trust,_,_,_,go=config(case)
    tag,policy_id,pair_list,req=caps.decode(ask);m=pair_machine()
    require(tag==b'FWask001' and policy_id==m.policy_id,'different public finite policy')
    tag,mode,n,root,signal,proofs,claims,data=unwire(packet)
    require(tag==b'FWsrc001' and mode in ('select','literal') and n==max(w[0] for w in pair_list),
            'incorrect source scope')
    rawpins=dict(pair_list)
    require(len(rawpins)==len(pair_list) and rawpins[n]==root and len(proofs)==len(rawpins) and all(w[0] in rawpins for w in req),
            'wrong old source selection')
    size,_=signed.read_digest(trust.origin,n,root,signal,go)
    for (old,pin),proof in zip(pair_list,proofs,strict=True):verify_consistency(old,n,pin,root,tuple(proof))
    if mode=='select':
        out,stats=fw.read(root,n,m,req,claims,data)
    else:
        require(type(data) is list and len(data)==n and not claims,'missing full original source')
        tree=Directory(TreeHash,False)
        for raw in data:tree.append_leaf(TreeHash.leaf(raw))
        require(tree.root()==root,'different original source')
        claims=answers(m,execute(m,data),req)
        out=[[(p,data[p]) for p in (v if r[4]=='full' else [] if v is None else [v])] for r,v in zip(req,claims,strict=True)]
        stats=dict(opened=list(range(n)),opened_raw_bytes=sum(map(len,data)))
    return dict(answers=sha256(caps.encode(out)).hexdigest(),signed_size=size,verified_original_heads=len(rawpins),**stats)


def legacy_read(case,ask,packet):
    _,trust,_,wasm,driver,go=config(case)
    tag,dates,req=caps.decode(ask)
    require(tag==b'LQask001','bad legacy query batch')
    pins,held,n=genesis.public_request(dates,req)
    tag,mode,raw,signal,evidence=unwire(packet)
    require(tag==b'LQsrc001' and mode in ('selected','rebuild') and len(raw)==n,'incorrect original legacy source')
    if mode=='rebuild':
        require(not evidence,'unneeded global-replay witness')
        out,stats=genesis.read_rows(trust,'ordinary',dates,req,signal,raw,driver,wasm,go,transport_batch=256)
        return dict(answers=sha256(caps.encode(out)).hexdigest(),signed_size=stats['external_signed_size'],
                    source_rows=n,held_native=len(held))
    require(len(evidence)==len(req),'missing exact-root native query')
    tree=Directory(TreeHash,True);positions=defaultdict(list)
    for v in raw:tree.append_leaf(TreeHash.leaf(v))
    size,_,_=signed.read(trust.origin,tree.at(n),signal,go)
    require(all(tree.at(t).root==h for t,h in pins.items()),'unrelated old raw pin')
    named={r[3] for r in req}
    with policy(driver,wasm,trust.policy) as mapped:
        for start in range(0,n,128):
            group=raw[start:start+128];names=mapped(group)
            require(len(names)==len(group),'incomplete original mapper')
            for i,ks in enumerate(names,start):
                for k in named.intersection(ks):positions[k].append(i)
    out=[]
    for r,opening in zip(req,evidence,strict=True):
        epoch,t,h,k,lo,hi,latest,aux=r
        upper=[0,*dates][epoch]
        state=checkpoint_service.State(upper,tree.at(upper).root,aux)
        # This verifies the selected facts against the client's native root,
        # without ascribing an unproved whole-map semantics to that root.
        native=compact.read(checkpoint_service.profile(),4,state,t,h,k,lo,hi,latest,opening)
        hits=positions[k];a=bisect_left(hits,lo);b=bisect_left(hits,hi,a)
        pts=hits[b-1:b] if latest and a<b else ([] if latest else hits[a:b])
        expected=tuple((p,raw[p]) for p in pts)
        require(tuple(native)==expected,'original projection differs from genuine indexed answer')
        out.append(expected)
    return dict(answers=sha256(caps.encode(out)).hexdigest(),signed_size=size,source_rows=n,held_native=len(held),
                indexed_openings=len(evidence),projected_occurrences=sum(map(len,positions.values())))


def checked_process(case,kind,p,ask,expect):
    proc=subprocess.run([sys.executable,__file__,'read',case,'--type',kind,'--ask',str(ask),'--packet',str(p)],capture_output=True)
    if expect is None:
        require(proc.returncode!=0,'corrupt witness accepted')
        return proc.stderr.decode().splitlines()[-1]
    if proc.returncode:raise RuntimeError(proc.stderr.decode())
    r=json.loads(proc.stdout)
    require(r['answers']==expect,'fresh receiver returned different original answers')
    return r


def run(case,path):
    s=obtain(case,144 if case=='go' else 464)
    folder=path/case;folder.mkdir(parents=True,exist_ok=True)
    n=len(s.raw);dates=[v.size for v in s.views['ordinary'][1:]]
    periods=dates[-3:]
    m=pair_machine();ys=execute(m,s.raw)
    signal=signed.prove(s.trust.origin,s.signature,s.tree,n,s.notes,digest_only=True)
    cut=s.tree.at(n);reports={}
    for label,req in [('tail',[(n,n-6,n,b'watched','latest')]),('historical',[
               (t,max(0,t-7),t,b'watched',mode) for t in periods for mode in ('full','latest')])]:
        truth=answers(m,ys,req);ends=sorted({n,*[r[0] for r in req]})
        pins=[[t,s.tree.at(t).root] for t in ends];proofs=[consistency_path(cut,t) for t in ends]
        request=caps.encode([b'FWask001',m.policy_id,pins,req]);ask=folder/(label+'.req');ask.write_bytes(request)
        expected=sha256(caps.encode([[(p,s.raw[p]) for p in (z if r[4]=='full' else [] if z is None else [z])]
                                     for r,z in zip(req,truth,strict=True)])).hexdigest()
        tick=perf_counter_ns()
        witness,stats=fw.make(cut,s.raw,m,req,truth)
        planning=perf_counter_ns()-tick
        # Strong contiguous-window control: scan leftward until the actual
        # raw slice makes its requested observations independent of hidden data.
        lo=min(r[1] for r in req);hi=max(r[2] for r in req)
        for a in reversed(range(lo+1)):
            block=contour(cut,s.raw,range(a,hi))
            try:fw.read(cut.root,n,m,req,truth,block)
            except ValueError:continue
            break
        else:raise AssertionError('full history did not support its own claims')
        # Each separate guarded interval suffices for its own historical
        # assertion. Unioning their positions can only restrict completions.
        guard_union=set()
        for query,answer in zip(req,truth,strict=True):
            for left in reversed(range(query[1]+1)):
                local=set(range(left,query[2]))
                candidate=contour(cut,s.raw,local)
                try:fw.read(cut.root,n,m,[query],[answer],candidate)
                except ValueError:continue
                guard_union.update(local);break
            else:raise AssertionError('missing individual guard')
        merged=contour(cut,s.raw,guard_union)
        _,_=fw.read(cut.root,n,m,req,truth,merged)
        greedy=merged
        for order in (sorted(guard_union,key=lambda i:(-len(s.raw[i]),i)),sorted(guard_union,reverse=True)):
            current=guard_union.copy();current_wire=merged
            for p in order:
                selected=current-{p};trial=contour(cut,s.raw,selected)
                if len(trial)>=len(current_wire):continue
                try:fw.read(cut.root,n,m,req,truth,trial)
                except ValueError:continue
                current=selected;current_wire=trial
            if len(current_wire)<len(greedy):greedy=current_wire
        context=[b'FWsrc001',None,n,cut.root,signal,proofs]
        controls={}
        for mode,contents in [('select',witness),('contiguous',block),('guard-union',merged),('greedy',greedy),('literal',s.raw)]:
            v=context.copy();v[1]='literal' if mode=='literal' else 'select'
            packet=wire([*v,[] if mode=='literal' else truth,contents])
            pp=folder/(label+'-'+mode+'.wire');pp.write_bytes(packet)
            result=checked_process(case,'finite',pp,ask,expected)
            controls[mode]=dict(wire_bytes=len(packet),native_witness_bytes=len(contents) if mode!='literal' else None,**result)
        # Authenticate the outcome to the correct old raw roots without any index receipt.
        bad=caps.decode(request);bad[1]=bytes(32)
        wrong=folder/(label+'-bad-policy');wrong.write_bytes(caps.encode(bad))
        err=checked_process(case,'finite',folder/(label+'-select.wire'),wrong,None)
        reports[label]=dict(finite_policy_sha256=m.policy_id.hex(),planning_ns=planning,plan=stats,controls=controls,
                            semantics='separately declared finite policy',wrong_policy_rejection=err,
                            contour_bytes=len(witness),requested_windows=len(req))
    # Independently exercise unmodified approved WASM and the actual old BI roots.
    freq=Counter(k for ks in s.labels for k in set(ks))
    names=[min(freq,key=lambda k:(-freq[k],k)),b'not-a-registered-query-source-key']
    req=[];native=[]
    for i,v in enumerate(s.views['ordinary'][1:],1):
        t,h,aux=release('ordinary',v)
        for key in names:
            q=[i,t,h,key,max(0,t-6),t,True,aux]
            req.append(q);native.append(s.ordinary.query(i,t,key,q[4],t,True))
    gold=sha256(caps.encode(wanted(s,req))).hexdigest()
    ask=folder/'legacy.req';ask.write_bytes(caps.encode([b'LQask001',dates,req]))
    origin=signed.prove(s.trust.origin,s.signature,s.tree,n,s.notes)
    modes={}
    for mode,proof in [('selected',native),('rebuild',[])]:
        packet=wire([b'LQsrc001',mode,s.raw,origin,proof]);pp=folder/('legacy-'+mode+'.wire');pp.write_bytes(packet)
        modes[mode]=dict(bytes=len(packet),**checked_process(case,'legacy',pp,ask,gold))
    bad=caps.decode(ask.read_bytes())
    last=bad[2][-1][0]
    for q in bad[2]:
        if q[0]==last:q[7]=bytes(32)
    wrong=folder/'legacy-bad-native';wrong.write_bytes(caps.encode(bad))
    modes['rejected_bad_native']=checked_process(case,'legacy',folder/'legacy-selected.wire',wrong,None)
    result=dict(case=case,real_signed_size=s.sources['ordinary'][2],unchanged_wasm=s.trust.policy.hex(),finite=reports,legacy=modes)
    (folder/'verified.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('op',choices=('run','read'));p.add_argument('case',choices=('go','sabre'))
    p.add_argument('--type',choices=('finite','legacy'));p.add_argument('--ask',type=Path);p.add_argument('--packet',type=Path)
    p.add_argument('--root',type=Path,default=ROOT);a=p.parse_args()
    if a.op=='read':
        f=finite_read if a.type=='finite' else legacy_read
        print(json.dumps(f(a.case,a.ask.read_bytes(),a.packet.read_bytes()),sort_keys=True))
    else:
        out=run(a.case,a.root)
        print(a.case,{k:{mode:v['wire_bytes'] for mode,v in val['controls'].items()} for k,val in out['finite'].items()})
