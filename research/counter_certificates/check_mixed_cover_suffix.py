"""Compare protected earlier-prefix/suffix queries under genuine one-receipt authorities and original raw controls."""

import argparse
from collections import Counter
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from time import perf_counter
from types import SimpleNamespace

from check_derived_source_cut import pack,unpack
from check_extended_source_queries import questions
from check_pascal_source_queries import reject
from check_shared_window_service import wanted
from check_source_extension import pinned
import covering_history as cv
import external_prefix_caps as caps
import mixed_earlier_cover as covers
import mixed_source_frames as frames
from packed_digit_runs import require
import shared_window_service as roles
import snapshot_window_service as regular


def installed(case,root,history):
    trust,_,host,notes=pinned(case,root);abi=root/'ct-semantic-vm-2026-11-18'
    images={k:(root/'horizon-projection-2026-11-21'/(f+'.id')).read_text().strip() for k,f in [('ordinary','final-binary_issuances'),('grouped','final-registered_rows')]}
    s=SimpleNamespace(trust=trust,host=host,notes=notes,images=images,reader=abi/'reader-policy',
                      wasm=(abi/'sumdb.wasm' if case=='go' else root/'typed-belt-argument-2026-11-18/ct-golden.wasm'))
    causal=case=='go';image=history/('causal-approved/causal_cover.id' if causal else 'cover-approved/covering_history.id')
    bh=(root/'flat-sorted-source-2026-11-22/approved/flat_sorted_source.id').read_text().strip()
    return SimpleNamespace(s=s,model='causal' if causal else 'static',image=bytes.fromhex(image.read_text().strip()),base_image=bytes.fromhex(bh)),bh


def cold(case,kind,root,history,request,response):
    checked,bh=installed(case,root,history);ask=unpack(request);v=unpack(response)
    require(type(ask) is list and len(ask)==4 and ask[0]==b'MXask001' and type(v) is list and len(v)==4 and v[0]==b'MXreply1','unrecognized protected mixed session')
    _,size,raw,queries=ask;qs=roles.read_questions(queries);_,carrier,ctx,body=v
    if carrier==b'cover':
        a,w=covers.authenticate(checked,kind,qs,ctx);end=a[0]
        require((end.size,end.raw)==(size,raw),'different requested native horizon')
        if body[0]==b'MXcover1':return covers.read(checked,kind,qs,a,w,body)
        return cv.read(kind,a,qs,body,live_max=w)
    require(carrier==b'flat','unknown original source role');a=frames.opened(checked.s,kind,bh,ctx)
    require((a.anchor.last.size,a.anchor.last.raw)==(size,raw),'different approved flat root scope')
    if body[0]==b'MXframe1':return frames.read(checked.s,kind,qs,a,body)
    return regular.read(a,qs,body)


def crossing(s,kind,c):
    views=s.views[kind];e=len(views)-1;n=roles.release(kind,views[-1])[0]
    left=Counter(k for row in s.labels[:c] for k in set(row));right=Counter(k for row in s.labels[c:] for k in set(row))
    both=sorted(left.keys()&right.keys(),key=lambda k:(-min(left[k],right[k]),k));earlier=sorted(left.keys()-right.keys());late=sorted(right.keys()-left.keys())
    keys=[*(both[:1]),*earlier[:1],*late[:1],b'absent-from-original-signed-history']
    qs=[]
    for i,view in enumerate(views):
        size,h,aux=roles.release(kind,view)
        for k in keys:
            for last in (False,True):qs.append([i,size,h,k,0,size,last,aux])
    _,_,aux=roles.release(kind,views[-1])
    for t in sorted({c,max(c+1,(c+n)//2),n}):
        for k in keys:
            for last in (False,True):qs.append([e,t,s.tree.at(t).root,k,max(0,c-16),t,last,aux])
    return qs


def all_answers(values):return sum(map(len,values))


def run(case,end,out,root,history):
    m=covers.setup(case,end,root,history);s=m.s;flat_root=root/'flat-sorted-source-2026-11-22';bh=(flat_root/'approved/flat_sorted_source.id').read_text().strip()
    dest=out/(case+str(end));dest.mkdir(parents=True,exist_ok=True);index=len(m.covers.bands)-2;epoch=len(m.frames.cuts)-2
    reports={}
    for kind in ('ordinary','grouped'):
        cctx=covers.context(m,kind);fctx=frames.actual_context(m,kind,flat_root)
        groups={'cross':crossing(s,kind,m.covers.bands[index].size),'rare':questions(s,kind,False),'popular':questions(s,kind,True),'all':s.requests[kind]}
        report={}
        for name,qs in groups.items():
            req=pack([b'MXask001',end,s.tree.at(end).root,roles.pack_questions(qs)]);truth=tuple(wanted(s,qs))
            ca,w=covers.authenticate(m,kind,qs,cctx);fa=frames.opened(s,kind,bh,fctx)
            result={};positives={}
            def price(label,carrier,ctx,body,reader,*,retain=False):
                stream=pack([b'MXreply1',carrier,ctx,body]);warm=pack(body);t=perf_counter();got=reader(unpack(warm));dt=perf_counter()-t
                if isinstance(got,tuple) and len(got)==2 and type(got[1]) is dict:got,meta=got
                else:meta={}
                assert tuple(got)==truth,label
                stats=dict(complete_bytes=len(stream),held_source_bytes=len(warm),checked_seconds=dt,**meta)
                if retain:
                    base=dest/(kind+'-'+name+'-'+label);base.with_suffix('.question').write_bytes(req);base.with_suffix('.wire').write_bytes(stream)
                    assert tuple(cold(case,kind,root,history,req,stream))==truth
                result[label]=stats;positives[label]=body
            for explicit in (False,True):
                suffix='rows' if explicit else 'guess';body=covers.build(m,kind,qs,index,explicit)
                price('band-'+suffix,b'cover',cctx,body,lambda obj:covers.read(m,kind,qs,ca,w,obj,metadata=True),retain=name in ('rare','all') and not explicit)
                body=frames.build(m,kind,qs,epoch,explicit)
                price('frame-'+suffix,b'flat',fctx,body,lambda obj:frames.read(s,kind,qs,fa,obj,stats=True),retain=name in ('rare','all') and not explicit)
            for rule,early,shared in [('cut',False,False),('window',True,False),('shared',True,True)]:
                for known in ([False,True] if m.model=='causal' else [False]):
                    body=cv.build(s,m.frames,m.covers,kind,qs,early=early,shared=shared,known_live=known)
                    price('cover-'+rule+('-live' if known else ''),b'cover',cctx,body,lambda obj:cv.read(kind,ca,qs,obj,live_max=w))
            for rule in ('latest','window','raw'):
                body,_=regular.build(s,m.frames,m.archive,kind,qs,mode=rule)
                price('flat-'+rule,b'flat',fctx,body,lambda obj:regular.read(fa,qs,obj))
            if name=='cross':
                b=deepcopy(positives['band-rows']);b[5]=[];reject(lambda:covers.read(m,kind,qs,ca,w,b))
                b=deepcopy(positives['band-guess']);b[4][0]+=b'x';reject(lambda:covers.read(m,kind,qs,ca,w,b))
                b=deepcopy(positives['band-guess']);b[1][1]=b[1][1][:-1]+bytes([b[1][1][-1]^1]);reject(lambda:covers.read(m,kind,qs,ca,w,b))
                b=deepcopy(positives['frame-rows']);b[7]=[[] for x in b[7]];reject(lambda:frames.read(s,kind,qs,fa,b))
                b=deepcopy(positives['frame-guess']);b[-1]=None;reject(lambda:frames.read(s,kind,qs,fa,b))
                q=deepcopy(qs);q[-1][7]=bytes(32);reject(lambda:covers.read(m,kind,q,ca,w,positives['band-guess']))
            report[name]=dict(requests=len(qs),returned=all_answers(truth),request_bytes=len(req),variants=result)
        reports[kind]=report
    return dict(case=case,end=end,genuine_signed_size=s.sources['ordinary'][2],model=m.model,band_seam=m.covers.bands[index].size,
                original_frame_seam=m.frames.cuts[epoch].size,profiles=reports)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=('go','sabre'));p.add_argument('end',type=int)
    p.add_argument('--root',type=Path,default=Path('tmp'));p.add_argument('--out',type=Path,default=Path('tmp/mixed-source-covers-2026-11-22'))
    p.add_argument('--history',type=Path,default=Path('tmp/history-layout-2026-11-22'));p.add_argument('--kind',choices=('ordinary','grouped'),default='ordinary');p.add_argument('--read',nargs=2,type=Path)
    a=p.parse_args()
    if a.read:
        request=a.read[0].read_bytes();require(unpack(request)[1]==a.end,'different requested original horizon')
        answer=cold(a.case,a.kind,a.root,a.history,request,a.read[1].read_bytes());res=dict(questions=len(answer),positions=all_answers(answer),answers_sha256=sha256(caps.encode(answer)).hexdigest())
    else:res=run(a.case,a.end,a.out,a.root,a.history)
    print(json.dumps(res,sort_keys=True))
