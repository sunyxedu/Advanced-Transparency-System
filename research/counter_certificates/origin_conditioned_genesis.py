"""True original replay after independent verification of the issuer and external raw terminal, charging all record bytes."""

from bisect import bisect_left
from types import SimpleNamespace

from check_ct_certified_service import policy
import checkpoint_manifest as manifest
from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import Directory
import shared_window_genesis as genesis
from shared_window_service import release
from licensed_record_projection import licensed_dates,native_endpoints,validate_origin


def read(kind,trust,journal,cached,q,packet,reader,wasm):
    require(type(packet) is list and len(packet)==3,'invalid original raw replay framing')
    dates,layout,tape=packet
    require(type(dates) is list and dates and len(dates)<trust.rules().stride and layout in (0,1,2),'wrong public raw calendar')
    licensed_dates(kind,trust,kind,journal,dates)
    pins,held,_=genesis.public_request(dates,q);n=dates[-1]
    rows=genesis.records(tape,layout,n);tree=Directory(TreeHash,True);hashes=[TreeHash.leaf(v) for v in rows]
    for h in hashes:tree.append_leaf(h)
    require((n,tree.at(n).root)==cached[:2] and all(tree.at(i).root==h for i,h in pins.items()),'different independently accepted raw origin')
    frames=[];keys={v[3] for v in q};occ={k:[] for k in keys}
    with policy(reader,wasm,trust.policy) as project:
        start=0
        for stop in dates:
            labels=[]
            for a in range(start,stop,128):labels.extend(project(rows[a:min(stop,a+128)]))
            require(len(labels)==stop-start,'missing true original mapper steps')
            group,_=manifest.from_leaves(trust.policy,start,hashes[start:stop],labels);frames.append(group)
            for p,gs in enumerate(labels,start):
                for k in set(gs)&keys:occ[k].append(p)
            start=stop
    cuts=SimpleNamespace(roots={end:tree.at(end).root for end in dates})
    views,end=native_endpoints(kind,trust,frames,cuts)
    validate_origin(kind,trust,kind,journal,end,end.vm if kind=='ordinary' else end.cut.continuation)
    require(all(release(kind,views[i])[2]==h for i,h in held.items()),'different claimed old native issuer')
    out=[]
    for _,_,_,key,lo,hi,last,_ in q:
        ps=occ[key];a,b=bisect_left(ps,lo),bisect_left(ps,hi)
        out.append(tuple((p,rows[p]) for p in ps[max(a,b-1) if last else a:b]))
    return tuple(out)
