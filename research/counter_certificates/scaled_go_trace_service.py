"""Warm native BI packets for previously verified signed-genesis views, with shared original historical outputs."""

from bisect import bisect_left
from collections import defaultdict

import checkpoint_service as svc
import compact_checkpoint_query as compact
import external_prefix_caps as caps
from packed_digit_runs import require
from shared_window_service import Coverage, merged
import shared_window_inputs as raw_links


def validate(views,requests):
    pins={}
    for i,n,h,k,lo,hi,last,aux in requests:
        require(i in views and type(k) is bytes and type(last) is bool and 0<=lo<=hi<=n<=views[i].size
                and views[i].mapping==aux and pins.setdefault(n,h)==h,'different historical application inputs')
    return pins


def truth(positions,rows,requests):
    result=[]
    for _,_,_,k,lo,hi,last,_ in requests:
        where=positions.get(k,())
        a,b=bisect_left(where,lo),bisect_left(where,hi)
        chosen=where[b-1:b] if last and a<b else where[a:b]
        result.append(tuple((p,rows[p]) for p in chosen))
    return result


def answer(views,requests,packet):
    pins=validate(views,requests)
    require(type(packet) is list and len(packet)==3,'wrong independently held BI query batch')
    mode,data,bridge=packet
    if mode in ('literal-old','literal-tip'):
        require(type(data) is list and len(data)==len(requests) and bridge==[], 'wrong native literal count')
        out=[]
        for q,body in zip(requests,data,strict=True):
            i,n,h,k,lo,hi,last,_=q
            cover=i if mode=='literal-old' else max(views)
            out.append(compact.read(svc.profile(),4,views[cover],n,h,k,lo,hi,last,caps.encode(body)))
        return out
    require(mode=='bands' and type(data) is list,'unknown shared native warm query')
    keys=sorted({q[3] for q in requests})
    observations=defaultdict(list)
    bodies={}
    for i,j,lo,hi,last,body in data:
        require(i in views and type(j) is int and 0<=j<len(keys) and type(last) is bool
                and 0<=lo<hi<=views[i].size,'unbound native posting window')
        view=views[i]
        rows=compact.read(svc.profile(),4,view,view.size,view.raw,keys[j],lo,hi,last,caps.encode(body))
        lower=rows[0][0] if last and rows else lo
        observations[keys[j]].append((lower,hi,rows))
        for p,v in rows:
            require(bodies.setdefault(p,v)==v,'inconsistent verified raw payload')
    known={k:Coverage(observations[k]) for k in keys}
    results=[known[q[3]].answer(q[4],q[5],q[6]) for q in requests]
    raw_links.verify(pins,{v.size:v.raw for v in views.values()},bodies,bridge)
    return results


def emit(archive,views,tree,rows,positions,requests,mode):
    pins=validate(views,requests)
    tip=max(views)
    def issue(i,n,k,lo,hi,last):
        return caps.decode(archive.query(i,n,k,lo,hi,last))
    if mode in ('literal-old','literal-tip'):
        return [mode,[issue(i if mode=='literal-old' else tip,n,k,lo,hi,last) for i,n,_,k,lo,hi,last,_ in requests],[]]
    require(mode in ('hull-old','hull-tip','bands-tip','full-tip','hull-earliest','full-earliest'),
            'unknown warm producer schedule')
    keys=sorted({q[3] for q in requests})
    ids={k:j for j,k in enumerate(keys)}
    parts=defaultdict(list)
    for i,n,h,k,lo,hi,last,aux in requests:
        if lo==hi:
            continue
        where=positions.get(k,())
        j=bisect_left(where,hi)-1
        lower=where[j] if last and j>=0 and where[j]>=lo else lo
        parts[i if mode=='hull-old' else tip,k].append((lower,hi))
    data=[]
    known={}
    for (i,k),ranges in sorted(parts.items()):
        if mode.endswith('-earliest'):
            high=max(b for _,b in ranges)
            i=next(j for j in sorted(views) if views[j].size>=high)
        v=views[i]
        if mode in ('full-tip','full-earliest'):
            scopes=[(0,v.size)]
        elif mode=='bands-tip':
            scopes=merged(ranges)
        else:
            scopes=[(min(a for a,_ in ranges),max(b for _,b in ranges))]
        for lo,hi in scopes:
            where=positions.get(k,())
            a,b=bisect_left(where,lo),bisect_left(where,hi)
            options=[[i,ids[k],lo,hi,False,issue(i,v.size,k,lo,hi,False)]]
            if a==b or b==a+1 and where[a]==lo:
                options.append([i,ids[k],lo,hi,True,issue(i,v.size,k,lo,hi,True)])
            data.append(min(options,key=lambda r:len(caps.encode(r))))
            for p in where[a:b]:
                known[p]=rows[p]
    bridge=raw_links.produce(tree,pins,{v.size:v.raw for v in views.values()},known)
    return ['bands',data,bridge]
