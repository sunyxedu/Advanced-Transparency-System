"""Execute genuine signed Sabre prefixes with the original mapper; record larger reconstructed auxiliary pins separately."""

import argparse
from base64 import b64decode
from bisect import bisect_left
from hashlib import sha256
import json
from pathlib import Path
from time import perf_counter

from build_raw_gap_guest import run as guest
from check_ct_certified_service import policy
from check_partial_wasm_reads import masks,erased
from check_shared_native_histories import obtain
from ct_cold_disclosure import TreeHash
import checkpoint_manifest as manifest
import external_prefix_caps as caps
from multihead_repair_receiver import best_transport
from partial_raw_gap_service import ranges,plan,prepare,delivery
from partial_wasm_guard import ROOT,evaluate
from raw_gap_pages import Pages
import shared_window_codec as codec
import shared_window_genesis as genesis
import shared_window_genesis_head as signed
from shared_window_service import pack_questions,release
from source_public_sample import load

DATA=Path('tmp/checkpoint-boundaries-2026-11-19/sabre8192.json')
VERIFY=Path(__file__).resolve().with_name('ct_public_prefix.py')


def origin(n):
    s=obtain('sabre',464)
    data=DATA.read_bytes();actual=load(data,VERIFY,'sabre');obj=json.loads(data)
    assert 464<=n<=len(actual.rows)
    sig=[obj['SignedHead'],len(actual.rows),actual.tree.root(),[],
         *[[b64decode(v,validate=True) for v in obj[k]] for k in ('ToHead','ToPinned','AfterPinned')]]
    return s,list(actual.rows[:n]),actual.tree,signed.prove(s.trust.origin,sig,actual.tree,n,s.notes)


def stock(s,rows):
    result=[]
    with policy(s.reader,s.wasm,s.trust.policy) as project:
        for i in range(0,len(rows),256):result.extend(set(x) for x in project(rows[i:i+256]))
    return result


def public_queries(s,rows,labels,tree,dates):
    idx=genesis.BinaryIndex();group=genesis.GroupIndex(s.trust.rules())
    roots={'ordinary':[idx.root],'grouped':[group.root]}
    leaves=[TreeHash.leaf(v) for v in rows];base=0;positions={}
    for end in dates:
        take=base
        def project(batch):
            nonlocal take
            out=labels[take:take+len(batch)];take+=len(batch);return out
        idx.frame(base,end,rows,leaves,project,set(),{},transport_batch=256)
        _,groups=manifest.from_leaves(s.trust.policy,base,leaves[base:end],labels[base:end]);group.append(groups)
        assert take==end
        for kind,root in [('ordinary',idx.root),('grouped',group.root)]:
            roots[kind].append(root)
            if len(roots[kind])<=len(s.views[kind]):
                assert release(kind,s.views[kind][len(roots[kind])-1])==(end,tree.at(end).root,root)
        for i in range(base,end):
            for k in labels[i]:positions.setdefault(k,[]).append(i)
        base=end
    keys=sorted(positions);popular=max(keys,key=lambda k:len(positions[k]))
    rare=next(k for k in keys if len(positions[k])==1)
    output={}
    for role in ('ordinary','grouped'):
        qs=[[0,0,TreeHash.empty,b'absent-key',0,0,False,roots[role][0]]]
        for j,stop in enumerate(dates,1):
            for t in sorted({stop,max(1,stop-5)}):
                for k,last,lo in [(popular,True,0),(rare,False,0),(b'absent-key',False,0),(popular,False,max(0,t-3))]:
                    qs.append([j,t,tree.at(t).root,k,lo,t,last,roots[role][j]])
        for cohort,q in [('sparse',qs),('popular',[*qs,[len(dates),len(rows),tree.at(len(rows)).root,popular,0,len(rows),False,roots[role][-1]]])]:
            expected=[]
            for _,_,_,k,lo,hi,last,_ in q:
                ps=positions.get(k,[]);a,b=bisect_left(ps,lo),bisect_left(ps,hi)
                matched=ps[b-1:b] if last and a<b else ps[a:b]
                expected.append(tuple((p,rows[p]) for p in matched))
            output[role,cohort]=(q,expected)
    return output


def setup(n,budget):
    s,rows,tree,signal=origin(n)
    dates=[v.size for v in s.views['ordinary'][1:]]+[m for m in (512,1024,2048,4096,8192) if 464<m<n]+[n]
    dates=sorted(set(dates))
    home=ROOT/('sabre'+str(n))/('p'+str(budget));home.mkdir(parents=True,exist_ok=True)
    labels=stock(s,rows);guard=ROOT/'sabre/guard/check'
    actual,seen=evaluate(guard,rows);assert actual==labels
    mask=masks(rows,seen);closed,_=evaluate(guard,erased(rows,mask),mask);assert closed==labels
    steps=plan([ranges(len(r),v) for r,v in zip(rows,mask,strict=True)],budget)
    packets,job,_,edges,blocks=prepare(rows,steps)
    pages=Pages(packets,job,dates)
    (home/'native.job').write_bytes(pages.job);(home/'native.journal').write_bytes(pages.journal)
    (home/'schedule').write_bytes(caps.encode(steps))
    heights=[v.size for v in s.views['ordinary'][1:]]
    tests=public_queries(s,rows,labels,tree,dates)
    full,fcodec=min((best_transport([b'RGfull01',signal,dates,k,genesis.record_tape(rows,k)]) for k in range(3)),
                    key=lambda q:len(q[0]))
    trials={}
    for (role,cohort),(q,expected) in tests.items():
        positions={p for v in expected for p,_ in v};area=home/(role+'-'+cohort);area.mkdir(exist_ok=True)
        obj=delivery(rows,packets,edges,n,positions,dates,signal,b'')
        obj[0]=b'RGpage01';obj[4],obj[5]=pages.prefix(edges.count)
        warm,method=best_transport(obj)
        for name,v in [('raw-control',full),('warm',warm),('dates',caps.encode(dates)),('req',codec.encode(pack_questions(q))[0]),
                       ('expected',caps.encode([sha256(caps.encode(v)).digest() for v in expected]))]:
            (area/name).write_bytes(v)
        trials[area.name]=dict(warm_bytes=len(warm),full_bytes=len(full),proof_break_even_bytes=len(full)-len(warm),
                               warm_codec=method,literal_codec=fcodec,positions=len(positions),asks=len(q),receipt_bytes=0)
    (home/'packets.json').write_text(json.dumps(trials,indent=2)+'\n')
    r=dict(records=n,raw_bytes=sum(map(len,rows)),raw_sha_data_blocks=sum(map(len,mask)),hidden_blocks=blocks,
           gap_count=edges.count,page_count=pages.tree.count,genuine_auxiliary_issuance_sizes=heights,
           experimental_auxiliary_sizes=[e for e in dates if e not in heights],signed_size=signal[0][0],cases=trials)
    (home/'scaled.json').write_text(json.dumps(r,indent=2)+'\n')
    print(n,r['gap_count'],[(k,x['proof_break_even_bytes']) for k,x in trials.items()],flush=True)


def seal(n,budget):
    from multihead_repair_receiver import transport
    home=ROOT/('sabre'+str(n))/('p'+str(budget));receipt=(home/'native.receipt').read_bytes()
    cases=json.loads((home/'packets.json').read_bytes())
    for name,r in cases.items():
        area=home/name;obj=transport((area/'warm').read_bytes());obj[3]=receipt
        wire,method=best_transport(obj);(area/'wire').write_bytes(wire)
        r.update(cold_bytes=len(wire),receipt_bytes=len(receipt),cold_codec=method)
    (home/'packets.json').write_text(json.dumps(cases,indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('setup','prove','seal'))
    p.add_argument('n',type=int);p.add_argument('budget',type=int)
    a=p.parse_args()
    if a.action=='setup':setup(a.n,a.budget)
    elif a.action=='prove':
        job=ROOT/('sabre'+str(a.n))/('p'+str(a.budget))/'native.job'
        for step in ('execute','prove','verify'):guest(job,step,pages=True)
    else:seal(a.n,a.budget)
