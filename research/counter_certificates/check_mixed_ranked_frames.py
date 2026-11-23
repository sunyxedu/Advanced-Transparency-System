"""Compare complete signed CARRY ranked/replay choices on the same old windows and source calendars."""

from hashlib import sha256
import json
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory

from check_extended_source_queries import native,cold
from check_lifetime_fused_source import current,queries
from check_shared_window_service import wanted
import external_prefix_caps as caps
import licensed_record_projection as licensed
from lifetime_first_raw import choices as full_raw
import mixed_ranked_frames as mixed
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require
from public_repair_service import wire
import rank_source_windows as ranked
import separable_record_projection as separate
import shared_manifest_source as carry
import zstandard


AREA=Path('tmp/mixed-ranked-frames-2026-11-23')


def mixed_questions(s,dense):
    views=s.views['ordinary']
    qr=[]
    for e,(old,new) in enumerate(zip(views,views[1:]),1):
        a,b=old.size,new.size
        names=sorted({name for v in s.labels[a:b] for name in v})
        if e in dense:
            qr.extend([e,b,new.raw,name,a,b,False,new.mapping] for name in names)
        qr.append([e,b,new.raw,b'absent-mixed-health-probe',a,b,True,new.mapping])
        if names:
            qr.append([e,b-1,s.tree.at(b-1).root,names[-1],0,b-1,True,new.mapping])
    return qr


def select(packet_set,v,meta,tag):
    # This is an exact exhaustive whole-packet Zstd-3 objective over the tested menus.
    # Four slower transports are priced separately on the short list.
    data=caps.encode(v)
    fast=b'RZ1'+zstandard.ZstdCompressor(level=3).compress(data)
    score=(len(fast),len(data),tag)
    winners=packet_set.setdefault('best',[])
    winners.append((score,tag,v,meta))
    winners.sort(key=lambda row:row[0])
    del winners[3:]
    packet_set.setdefault('all',[]).append([tag,len(fast),len(data)])


def check(case,n,cohort):
    s,parent,signature=current(case,n)
    E=len(s.views['ordinary'])-1
    ending=set(range(1,E+1))
    qs=queries(s) if cohort=='original' else mixed_questions(s,{E} if cohort=='late' else {i for i in ending if i%2==0})
    truth=tuple(wanted(s,qs))
    gold=sha256(caps.encode(truth)).hexdigest()
    result={}
    raw_source=carry.authenticate(s.trust,parent,s.host)
    receipt=parent.read_bytes()
    journal=b'CPCARRY1'+s.trust.policy+pack('>QI',raw_source.size,raw_source.epochs)+raw_source.target
    predictor=(s.reader,s.wasm)
    pub=mixed.Publisher(s,qs)
    jobs=licensed.Workload(s,qs)
    need=jobs.output
    groups={'joint':{},'previous-global':{}}
    cands={}
    for mask in range(1<<E):
        selected={i for i in range(E) if mask>>i&1}
        frame,stats=pub.body(selected)
        obj=[b'LFfirst1',receipt,signature,frame]
        select(groups['joint'],obj,dict(replayed=len(mixed._coordinates(pub.ends,selected)),rank_bytes=stats['bytes']),str(mask))
        direct={p for i in selected for p in range(pub.bounds[i],pub.bounds[i+1])}
        bodies=[('output',need)]
        if not direct<=need:
            bodies.append(('full-selected',need|direct))
        for name,opened in bodies:
            p,stats=jobs.packet({i+1 for i in selected},opened)
            select(groups['previous-global'],[b'LPbatch1','carry',receipt,jobs.evidence,p],stats,f'{mask}-{name}')
    for family,g in groups.items():
        for _,tag,obj,meta in g['best']:
            cands[family+'/'+tag]=obj,meta
    controls,stats=separate.plan(jobs,independent_compression=True)
    cands['previous-separate']=[b'LPframeA','carry',receipt,jobs.evidence,controls],dict(frames=stats['choices'])
    original=native(s,'ordinary',qs)
    require(tuple(cold(s,'ordinary',qs,original))==truth,'different native BI answer')
    cands['independent-BI']=original,{}
    body,_=ranked.build(s,qs,early=False)
    cands['all-ranked']=[b'LFfirst1',receipt,signature,body],{}
    baseline=full_raw(s,receipt,signature)['raw-carry']
    expected_extra=[(role,i,v.mapping if role=='ordinary' else v.root) for role in ('ordinary','grouped')
                    for i,v in enumerate(s.views[role])]
    grouped=[[ *q[:-1],s.views['grouped'][q[0]].root] for q in qs]
    folder=AREA/(case+str(n))/cohort
    folder.mkdir(exist_ok=True,parents=True)
    signed_bytes=sha256(caps.encode(signature)).hexdigest()
    result['all-raw']=dict(bytes=len(baseline[1]),codec=baseline[0])
    from lifetime_transpose_source import read_first
    require(read_first(s.trust,s.host,s.notes,qs,baseline[1],mapper=predictor)[0]==truth,'different full raw answer')
    for label,(v,meta) in cands.items():
        buf,codec=best_transport(v)
        decoded=transport(buf)
        family=label.split('/')[0]
        if family in ('joint','all-ranked'):
            require(read_first(s.trust,s.host,s.notes,qs,buf,mapper=predictor)[0]==truth,'different fused signed source')
        if family=='joint':
            for role,requests in [('ordinary',qs),('grouped',grouped)]:
                values,p=mixed.read_projection(raw_source,signature,s.notes,requests,decoded[3],predictor,kind=role,held=expected_extra)
                require(values==truth and p.binary_views==tuple(s.views['ordinary']) and p.grouped_views==tuple(s.views['grouped']),
                        'different post-authentication result or old original history')
        elif family in ('previous-global','previous-separate'):
            func=licensed.read if family=='previous-global' else separate.read
            values=func('ordinary',s.trust,'carry',journal,decoded[3],qs,decoded[4],s.reader,s.wasm,s.notes)
            require(tuple(values[0] if family=='previous-global' else values)==truth,'different earlier source control')
        elif family=='independent-BI':
            require(tuple(cold(s,'ordinary',qs,decoded))==truth,'different direct BI result')
        (folder/(label.replace('/','-')+'.cold')).write_bytes(buf)
        result[label]=dict(bytes=len(buf),codec=codec,**meta)
    (folder/'all-raw.cold').write_bytes(baseline[1])
    selected=min((k for k in result if k.startswith('joint/')),key=lambda k:result[k]['bytes'])
    frame=transport((folder/(selected.replace('/','-')+'.cold')).read_bytes())[3]
    def reject(tag,fn):
        try:fn()
        except (ValueError,RuntimeError):return tag
        raise AssertionError('accepted '+tag)
    bad=[*expected_extra[:-1],('grouped',E,bytes(32))]
    negative=[reject('different old original grouped root',lambda:mixed.read_projection(raw_source,signature,s.notes,qs,frame,predictor,held=bad))]
    changed=[list(q) for q in qs]
    i=next(j for j,q in enumerate(qs) if q[1]<s.views['ordinary'][q[0]].size)
    changed[i][2]=bytes(32)
    negative.append(reject('different interior original raw pin',lambda:mixed.read_projection(raw_source,signature,s.notes,changed,frame,predictor)))
    source_size=sum(map(len,s.raw[:n]))
    out=dict(case=case,n=n,calendar=pub.ends,queries=len(qs),output=len(need),output_bytes=sum(len(s.raw[p]) for p in need),
        original_bytes=source_size,gold=gold,signature_sha256=signed_bytes,candidates=result,exhaustive={k:v['all'] for k,v in groups.items()},negative=negative)
    (folder/'verified.json').write_text(json.dumps(out,indent=2)+'\n')
    print(case,n,cohort,selected,result[selected]['bytes'],sorted((v['bytes'],k) for k,v in result.items())[:4],flush=True)


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case');p.add_argument('n',type=int);p.add_argument('cohort',choices=('original','late','alternating'))
    a=p.parse_args()
    check(a.case,a.n,a.cohort)
