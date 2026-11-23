"""Reprice all retained modes and recheck previously generated cold transition tapes directly from the source at the winners."""

import argparse
from hashlib import sha256
from io import BytesIO
import json

from measure_traffic_linked_directory import OUT,prepare
from native_reorder_tape import take
from packed_digit_runs import require
from traffic_linked_directory import EMPTY,LinkedStore,decode,routes_with_order
from traffic_linked_transition import verify


def audit(case):
    base=OUT/case;frames,_,_,_,_,meta=prepare(case);by={}
    for path in sorted(base.glob('*/metrics.json')):
        area=path.parent;d=json.loads(path.read_text());bt=(area/'birth-order').read_bytes() if (area/'birth-order').is_file() else None
        routes=routes_with_order((area/'routes').read_bytes(),bt);names=sorted(routes.born)
        direct=(area/'key-id.archive').read_bytes()
        if not (area/'values.archive').is_file():
            nodes,hashes,_,roots=decode(direct,names);repacked=LinkedStore();ids=[0]
            for (tag,k,h),digest in zip(nodes[1:],hashes[1:],strict=True):
                v=repacked.join(ids[k],ids[h]) if tag else repacked.leaf(k,h)
                require(repacked.hashes[v]==digest,'different identified old value');ids.append(v)
            pooled,_=repacked.encode([ids[r] for r in roots],names,True,pool_heads=True)
            (area/'values.archive').write_bytes(pooled)
        files=[area/'key-id.archive',area/'values.archive'];best=min(files,key=lambda f:f.stat().st_size)
        node,hashes,_,roots=decode(best.read_bytes(),names)
        require(sha256(b''.join(hashes[v] for v in roots)).hexdigest()==d['roots_digest'],'a publication root changed')
        route_bytes=(area/'routes').stat().st_size+(len(bt) if bt else 0)
        pred_bytes=(area/'order').stat().st_size
        by[area.name]=dict(best_archive=best.name,directory_bytes=best.stat().st_size,route_bytes=route_bytes,
            optional_pred_index=pred_bytes,all_in=route_bytes+pred_bytes+best.stat().st_size,
            direct_points=len(direct),pooled_points=(area/'values.archive').stat().st_size,
            leaf_requests=d['native_leaf_requests'],join_requests=d['native_join_requests'],memoized=d['memoized'],
            blocks=d['memoized_blocks'],forks=d['update_forks'],reconfiguration_forks=d['extra_reconfiguration_forks'],
            future=d['future_information'],adapts_to_current=d.get('current_batch_training',False),
            source_bytes=d['transitions_bytes'],native_checks=d['direct_query_checks'],root_fingerprint=d['roots_digest'])
    winners=set()
    for future in (False,True):
        options=[k for k,v in by.items() if v['future']==future]
        if options:
            for field in ('all_in','blocks'):winners.add(min(options,key=lambda k:(by[k][field],k)))
    for k in sorted(winners):
        source=BytesIO((base/k/'transitions').read_bytes());trace=[EMPTY]
        for rows in frames:trace.append(verify(trace[-1],rows,take(source,int.from_bytes(take(source,4),'big')))[0])
        require(not source.read(1) and sha256(b''.join(trace)).hexdigest()==by[k]['root_fingerprint'],'false archived delta')
        by[k]['source_reaudited']=True
    ordered=json.loads((base/'ordered-controls/checked.json').read_text())
    report=dict(source=meta,actual_releases=len(frames),ordered=ordered,winners=sorted(winners),linked=by)
    (base/'summary.json').write_text(json.dumps(report,indent=2)+'\n')
    print(case,[(k,by[k]['all_in'],by[k]['blocks']) for k in sorted(winners)])


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=('go','noisy'));audit(p.parse_args().case)
