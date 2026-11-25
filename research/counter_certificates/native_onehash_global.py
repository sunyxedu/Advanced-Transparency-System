"""Lower-bound joint date-budget and one-hash storage without fixing a preselected cache."""

import argparse
from array import array
import fcntl
from hashlib import sha256
from itertools import accumulate
import json
import os
from tempfile import NamedTemporaryFile
from time import process_time

import external_prefix_caps as cbor
from lifetime_cache_frontier import minimum_cache,missing_counts
from native_onehash_cover import cover_graph,verify_cover
from native_onehash_service import Instance,NAMES,graph_id
from packed_digit_runs import require


def _write(path,data):
    with NamedTemporaryFile(dir=path.parent,prefix=path.name+'.',delete=False) as tmp:
        name=tmp.name
        try:tmp.write(data);tmp.flush();os.replace(name,path)
        finally:
            if os.path.exists(name):os.unlink(name)


def source_id(d):
    return [b'OneHashGlobal1',d.case,d.plan.identity,sha256(cbor.encode([d.dates,d.raw.roots])).digest(),len(d.periods)]


def full_matching(d):
    """Independent lower at D=empty, streamed without materializing the full graph."""
    n=len(d.periods)
    used=bytearray(n);pairs=[]
    for u,v,_ in d.dependencies(bytearray(n)):
        if not used[u] and not used[v]:
            require(u!=v,'proper dependency is a self-loop')
            used[u]=used[v]=1;pairs.append([u,v])
    return pairs


def check_matching(d,pairs):
    n=len(d.periods);mate=array('i',[-1])*n
    for u,v in pairs:
        require(type(u) is int and type(v) is int and 0<=u<n and 0<=v<n and u!=v and mate[u]<0 and mate[v]<0,
                'invalid disjoint original-graph matching')
        mate[u]=v;mate[v]=u
    unseen=len(pairs)
    for u,v,_ in d.dependencies(bytearray(n)):
        if mate[u]==v:
            unseen-=1;mate[u]=mate[v]=-2
    require(not unseen,'nonedge in full-graph lower witness')
    return len(pairs)


def mask_for_dates(periods,dates,e):
    require(dates==sorted(set(dates)) and all(type(t) is int and 0<=t<e for t in dates),
            'invalid original certificate dates')
    mark=[0]*e
    for t in dates:mark[t]=1
    prefix=[0,*accumulate(mark)]
    return bytearray(prefix[b+1]>prefix[a] for a,b in periods)


def bounds(d,tag,full,verify=False):
    context=source_id(d)
    original=json.loads((d.dest/'frontier.json').read_bytes())['profiles'][tag]
    date_limit=([64]*len(d.dates) if tag=='64' else
                [n//4 for n in missing_counts(d.periods,bytearray(len(d.periods)),len(d.dates))])
    path=d.dest/('whole-'+tag+'-onehash-global.cbor')
    if verify:
        tag0,identity,source_tag,dates,packed,upper,proof=cbor.decode(path.read_bytes())
        require((tag0,identity,source_tag)==(b'DateCover1',context,tag),'different global certificate source')
    else:
        dates=original['certificate_dates']
    hit=mask_for_dates(d.periods,dates,len(d.dates))
    price=sum(hit)-sum(date_limit[t] for t in dates)
    require(price==original['digest_words'] and sum(minimum_cache(d.periods,date_limit))==price,
            'the stated original-date witness no longer attains the pure budget minimum')
    outside,_=d.graph(hit)
    if verify:
        require(graph_id(outside)==packed,'different original graph outside the sampled dates')
    else:
        selected,proof,_=cover_graph(outside)
        upper=sorted(selected);packed=graph_id(outside)
        _write(path,cbor.encode([b'DateCover1',context,tag,dates,packed,upper,proof]))
    checked=verify_cover(outside,upper,proof)
    total=max(full,price+checked['lower'])
    return dict(global_lower=total,global_date_lower=price,global_outside_lower=checked['lower'],
                global_outside_upper=checked['upper'],global_full_matching_lower=full,
                global_outside_exact=checked['exact'],global_dates=dates,global_selected_dates_cost=sum(date_limit[t] for t in dates),
                global_hit_words=sum(hit),global_outside_incident=len(outside),
                global_certificate=path.name,global_certificate_sha256=sha256(path.read_bytes()).hexdigest(),
                global_full_matching_certificate='whole-onehash-full-matching.cbor',
                global_full_matching_method='streamed maximal matching of actual optional parent/operand pairs')


def run(case,tags,verify):
    d=Instance(case)
    summary=d.dest/'onehash.json'
    path=d.dest/'whole-onehash-full-matching.cbor'
    doc={}
    start=process_time()
    if verify:
        ident,pairs=cbor.decode(path.read_bytes());require(ident==source_id(d),'unrelated native full matching')
    else:
        pairs=full_matching(d)
        _write(path,cbor.encode([source_id(d),pairs]))
    size=check_matching(d,pairs)
    for tag in tags:
        doc[tag]=bounds(d,tag,size,verify)
        print(case,tag,doc[tag]['global_date_lower'],doc[tag]['global_outside_lower'],size,doc[tag]['global_lower'],flush=True)
    elapsed=process_time()-start
    with (d.dest/'onehash.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        data=json.loads(summary.read_bytes())
        for tag,record in doc.items():
            result=data['profiles'][tag]
            require(record['global_lower']<=result['paid'],'global one-hash lower exceeds actual feasible total')
            if verify:require(all(result[k]==v for k,v in record.items()),'incorrect stated global lower')
            else:result.update(record)
        if not verify:
            data['global_certificate_cpu_s']=elapsed
            _write(summary,(json.dumps(data,indent=2)+'\n').encode())


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=[*NAMES,'all'])
    p.add_argument('--tag',choices=('64','quarter','both'),default='both');p.add_argument('--verify',action='store_true')
    q=p.parse_args()
    for case in (NAMES if q.case=='all' else [q.case]):
        run(case,('quarter','64') if q.tag=='both' else (q.tag,),q.verify)
