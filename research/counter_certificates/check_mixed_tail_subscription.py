"""Many old keys over a new tail, with optional mandatory delivery of the original tail bytes."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from check_derived_source_cut import pack,unpack
from check_shared_window_service import wanted
from check_mixed_cover_suffix import installed
from ct_cold_disclosure import TreeHash
import covering_history as cv
import external_prefix_caps as caps
import mixed_earlier_cover as mix
import mixed_native_issuer as issuer
import mixed_source_frames as frame
from monotone_graph import Reader
from packed_digit_runs import require
import rank_batch_service as ranked
import rank_envelope_batch as ranks
import shared_window_service as sessions
import snapshot_window_service as windows


def substitute(value,mapping):
    if type(value) is bytes and value in mapping:return {0:mapping[value]}
    if type(value) in (list,tuple):return [substitute(x,mapping) for x in value]
    return value


def expand(value,raw):
    if type(value) is dict:
        require(set(value)=={0} and type(value[0]) is int and 0<=value[0]<len(raw),'unbound shared record');return raw[value[0]]
    if type(value) is list:return [expand(x,raw) for x in value]
    return value


def raw_fields(s,c):
    n=len(s.raw);raw=list(s.raw[c:]);pins={n:s.tree.at(n).root};body=bytearray()
    ranks._raw_packet(s.tree.at(n),ranks._params(n,pins),list(range(c,n)),pins,body)
    return [c,bytes(body),raw]


def raw_read(n,root,start,fields):
    c,links,raw=fields;require(c==start and len(raw)==n-c and all(type(v) is bytes for v in raw),'different mandatory physical window')
    points=list(range(c,n));values={p:TreeHash.leaf(v) for p,v in zip(points,raw,strict=True)};pins={n:root}
    r=Reader(links);ranks._read_raw(n,ranks._params(n,pins),points,pins,values,r);r.done();return raw


def cold(case,kind,root,history,request,response):
    pub,bh=installed(case,root,history);ask=unpack(request);msg=unpack(response)
    require(type(ask) is list and len(ask)==5 and ask[0]==b'MXsubreq' and type(msg) is list and len(msg) in (4,5),'incorrect combined raw and key request')
    _,end,pin,mandatory,encoded=ask;qs=sessions.read_questions(encoded);tag,carrier,ctx=msg[:3]
    require((tag==b'Xlogical' and mandatory is None and len(msg)==4) or (mandatory is not None and type(mandatory) is int and 0<=mandatory<=end
            and (tag==b'Xinclude' and len(msg)==4 or tag==b'Xoutside' and len(msg)==5)),'different requested raw delivery')
    if carrier==b'cover':
        approved,w=mix.authenticate(pub,kind,qs,ctx);tip=approved[0]
        def check(p):return mix.read(pub,kind,qs,approved,w,p) if p[0]==b'MXcover1' else cv.read(kind,approved,qs,p,live_max=w)
    elif carrier==b'flat':
        approved=frame.opened(pub.s,kind,bh,ctx);tip=approved.anchor.last
        def check(p):return frame.read(pub.s,kind,qs,approved,p) if p[0]==b'MXframe1' else windows.read(approved,qs,p)
    else:
        require(carrier==b'issuer' and type(ctx) is list and len(ctx)==2,'different original directory');src=sessions.original_source(kind,pub.s.trust,pub.s.images[kind],pub.s.host,pub.s.notes,caps.encode([ctx[0],caps.decode(ctx[1])]))
        tip=src[1].state if kind=='ordinary' else src[1].cut
        def check(p):
            if p[0]==b'MXissue1':return issuer.read(pub.s,kind,qs,src,p)
            require(kind=='ordinary','wrong batched native key role');return ranked.read(src,qs,caps.encode(p))[0]
    require((tip.size,tip.raw)==(end,pin),'different immutable original location')
    payload=msg[-1];returned=[]
    if tag==b'Xoutside':
        returned=raw_read(end,pin,mandatory,msg[3]);payload=expand(payload,returned)
    answers=check(payload)
    if tag==b'Xinclude':
        offsets={b'MXcover1':4,b'MXframe1':6,b'MXissue1':5};require(payload[0] in offsets,'not a fully verified inline raw suffix')
        raw=payload[offsets[payload[0]]];start=end-len(raw);require(start<=mandatory,'unproved requested raw prefix');returned=raw[mandatory-start:]
    return tuple(answers),tuple(returned)


def workload(s,kind,c,history):
    held=sorted({k for row in s.labels[:c] for k in row});views=s.views[kind];last=len(views)-1;n,h,aux=sessions.release(kind,views[-1]);qs=[]
    for k in [*held,b'absent-from-genuine-new-tail']:
        for flag in (False,True):qs.append([last,n,h,k,c,n,flag,aux])
    if history:
        # A real historic answer and an irrevocable crossing miss are required as well.
        before=max(held,key=lambda k:sum(k in row for row in s.labels[:c]));absent=b'absent-across-entire-genuine-input'
        qs.extend([[last,n,h,before,0,n,False,aux],[last,n,h,absent,0,n,True,aux]])
    for e,v in enumerate(views[:-1]):
        size,old,a=sessions.release(kind,v);qs.append([e,size,old,b'check-issued-pin',0,0,False,a])
    return qs


def exhibit(case,end,kind,out,root,history):
    m=mix.setup(case,end,root,history);s=m.s;first=len(m.frames.cuts)-2;c=m.frames.cuts[first].size;qs=workload(s,kind,c,True);truth=tuple(wanted(s,qs))
    ctx=[s.receipts[kind].read_bytes(),caps.encode(s.signature)];p=issuer.build(m,kind,qs,first);where=out/(case+str(end));where.mkdir(exist_ok=True,parents=True)
    window=raw_fields(s,c)
    for suffix in (False,True):
        mandatory=c if suffix else None;q=pack([b'MXsubreq',end,s.tree.at(end).root,mandatory,sessions.pack_questions(qs)])
        wire=pack([b'Xinclude' if suffix else b'Xlogical',b'issuer',ctx,p]);a,raw=cold(case,kind,root,history,q,wire);assert a==truth and raw==(s.raw[c:] if suffix else ())
        filename=where/(kind+'-subscriber-'+('raw' if suffix else 'keys'));filename.with_suffix('.question').write_bytes(q);filename.with_suffix('.wire').write_bytes(wire)
        if kind=='ordinary':
            native,_=ranked.build(s,qs);native=caps.decode(native)
            control=(pack([b'Xoutside',b'issuer',ctx,window,substitute(native,{v:j for j,v in enumerate(window[-1])})]) if suffix else pack([b'Xlogical',b'issuer',ctx,native]))
            assert cold(case,kind,root,history,q,control)==(a,raw)
        if suffix:
            from check_pascal_source_queries import reject
            bad=unpack(q);bad[3]=c-1;reject(lambda:cold(case,kind,root,history,pack(bad),wire))
    return dict(cut=c,end=end,questions=len(qs),certified_tail=len(raw),answers=sum(map(len,truth)),cold_bytes=len(wire),sha256=sha256(wire).hexdigest())


def benchmark(case,end,root,history):
    m=mix.setup(case,end,root,history);s=m.s;flatdir=root/'flat-sorted-source-2026-11-22';bid=(flatdir/'approved/flat_sorted_source.id').read_text().strip()
    final=m.frames.cuts[-1];older=len(m.frames.cuts)-2;band=len(m.covers.bands)-2
    cuts={'frame':m.frames.cuts[older].size,'band':m.covers.bands[band].size};report={}
    for kind in ('ordinary','grouped'):
        cvctx=mix.context(m,kind);oldctx=frame.actual_context(m,kind,flatdir);nativectx=caps.encode([s.receipts[kind].read_bytes(),s.signature]);src=sessions.original_source(kind,s.trust,s.images[kind],s.host,s.notes,nativectx)
        groups={}
        for previous,c in cuts.items():
            for history_queries in (False,True):
                name=previous+('-cross' if history_queries else '-tail');qs=workload(s,kind,c,history_queries);truth=tuple(wanted(s,qs));required=raw_fields(s,c);assert raw_read(end,final.raw,c,required)==list(s.raw[c:end])
                native_rows={v:j for j,v in enumerate(required[-1])};ca,w=mix.authenticate(m,kind,qs,cvctx);fa=frame.opened(s,kind,bid,oldctx)
                costs={};contexts={b'cover':cvctx,b'flat':oldctx,b'issuer':[s.receipts[kind].read_bytes(),caps.encode(s.signature)]}
                def price(label,carrier,packet,check,suffix_index=None):
                    # The native query proof always survives a real shared-record round trip.
                    assert tuple(check(unpack(pack(packet))))==truth
                    body=pack(packet);cold=pack([b'Xlogical',carrier,contexts[carrier],packet]);inline=False
                    if suffix_index is not None:
                        embedded=packet[suffix_index];first=end-len(embedded)
                        if first<=c:
                            assert embedded[c-first:]==required[-1];mandatory=pack([b'Xinclude',carrier,contexts[carrier],packet]);held=pack([b'Xincbody',packet]);inline=True
                    if not inline:
                        shortened=substitute(packet,native_rows);mandatory=pack([b'Xoutside',carrier,contexts[carrier],required,shortened]);held=pack([b'Xoutbody',required,shortened])
                        _,_,_,data,response=unpack(mandatory);restored=expand(response,raw_read(end,final.raw,c,data));assert tuple(check(restored))==truth
                    costs[label]=dict(cold=len(cold),held=len(body),complete_with_required_raw=len(mandatory),held_with_required_raw=len(held),raw_inline=inline)
                b=mix.build(m,kind,qs,band,False);price('band-raw',b'cover',b,lambda p:mix.read(m,kind,qs,ca,w,p),4)
                b=frame.build(m,kind,qs,older,False);price('frame-raw',b'flat',b,lambda p:frame.read(s,kind,qs,fa,p),6)
                b=issuer.build(m,kind,qs,older);price('issuer-raw',b'issuer',b,lambda p:issuer.read(s,kind,qs,src,p),5)
                for rule,early,shared in [('cut',False,False),('window',True,False),('shared',True,True)]:
                    for known in ([False,True] if m.model=='causal' else [False]):
                        b=cv.build(s,m.frames,m.covers,kind,qs,early=early,shared=shared,known_live=known)
                        price('cv-'+rule+('-live' if known else ''),b'cover',b,lambda p:cv.read(kind,ca,qs,p,live_max=w))
                for rule in ('window','raw','latest'):
                    b,_=windows.build(s,m.frames,m.archive,kind,qs,mode=rule);price('bplus-'+rule,b'flat',b,lambda p:windows.read(fa,qs,p))
                if kind=='ordinary':
                    b,_=ranked.build(s,qs);price('native-batched',b'issuer',caps.decode(b),lambda p:ranked.read(src,qs,caps.encode(p))[0])
                groups[name]=dict(seam=c,questions=len(qs),raw_items=len(required[-1]),physical_bytes=sum(map(len,required[-1])),
                                  answers=sum(map(len,truth)),unique_answer_rows=len({p for x in truth for p,_ in x}),variants=costs)
        report[kind]=groups
    return dict(case=case,end=end,signed_size=s.sources['ordinary'][2],profiles=report)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=('go','sabre'));p.add_argument('end',type=int)
    p.add_argument('--root',type=Path,default=Path('tmp'));p.add_argument('--history',type=Path,default=Path('tmp/history-layout-2026-11-22'))
    p.add_argument('--out',type=Path,default=Path('tmp/mixed-source-covers-2026-11-22'));p.add_argument('--kind',choices=('ordinary','grouped'),default='ordinary');p.add_argument('--exhibit',action='store_true');p.add_argument('--read',nargs=2,type=Path)
    a=p.parse_args()
    if a.read:
        q=a.read[0].read_bytes();require(unpack(q)[1]==a.end,'different expected mixed source size');ans,raw=cold(a.case,a.kind,a.root,a.history,q,a.read[1].read_bytes());result=dict(queries=len(ans),returned=sum(map(len,ans)),mandatory_raw=len(raw),answers_sha256=sha256(caps.encode(ans)).hexdigest())
    elif a.exhibit:result=exhibit(a.case,a.end,a.kind,a.out,a.root,a.history)
    else:result=benchmark(a.case,a.end,a.root,a.history)
    print(json.dumps(result,sort_keys=True))
