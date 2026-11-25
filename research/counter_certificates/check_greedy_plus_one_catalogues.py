"""A causal, locally minimum connector control at the same one-extra-level cap."""

import argparse
from bisect import bisect_left
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import signal
from time import perf_counter, process_time

from catalog_splice_height import endpoint, refine_height
from catalog_splice_storage import IssuedWriter, Writer
from certify_catalog_height_price import backward
from check_catalog_splice_source import collect
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode
from ordered_catalog_receipt import digest, merge_packet, query_packet, verify_merge, verify_query
from ordered_catalog_splice import assemble, coarsest, leaf
from packed_digit_runs import require


OUT=Path('tmp/local-one-height-2026-11-25')
BLOCK=Path('tmp/one-level-posting-blocks-2026-11-25')


def track(case, timeout):
    rows,raw,dates,labels,independent,policy,source=collect(case)
    folder=OUT/case
    folder.mkdir(exist_ok=True,parents=True)
    leaves,issue_at,postings=[],[],{}
    dateset=set(dates)
    for p,(row,keys,other) in enumerate(zip(rows,labels,independent,strict=True)):
        names=sorted(set(keys))
        require(names==sorted(set(other)),'two original source transcriptions differ')
        hashed=TreeHash.leaf(row)
        for k in names:
            leaves.append(leaf(k,p,hashed))
            postings.setdefault(k,[]).append(p)
        if p+1 in dateset:
            issue_at.append((p+1,len(leaves)))
    full,issued=Writer(leaves),IssuedWriter(leaves)
    peaks,history=[],[]
    start=0
    counts,slack,extra=Counter(),Counter(),Counter()
    begin,clock=perf_counter(),process_time()
    def interrupted(signum,frame):
        raise TimeoutError(f'local exact control exceeded {timeout} seconds')
    signal.signal(signal.SIGALRM,interrupted)
    signal.alarm(timeout)
    try:
        for t,n in issue_at:
            for v in leaves[start:n]:
                while peaks and peaks[-1].head.n==v.head.n:
                    left=peaks.pop()
                    s=left.head.n+v.head.n
                    cap=(s-1).bit_length()+1
                    base=coarsest(left,v)
                    pieces=refine_height(base,cap)
                    w=len(pieces)-len(base)
                    require(w>=0 and (endpoint(pieces)-1).bit_length()<=cap,'infeasible native cut')
                    root=assemble([u for _,u in pieces])
                    packet=merge_packet(left,v,pieces)
                    actual,p=verify_merge([digest(left),digest(v)],packet,result=digest(root),height=cap)
                    require(actual==digest(root) and p==len(pieces),'wrong witnessed new catalogue')
                    if w:
                        require(backward(base,cap,w-1)<0,'cheaper real source cut also fits')
                    full.catalogue(left,v,root,pieces)
                    counts.update(merges=1,forced_splits=len(base)-2,
                                  voluntary_splits=w,new_connectors=len(pieces)-1,
                                  separate_merge_witness_bytes=len(packet))
                    slack[root.head.height-(s-1).bit_length()]+=1
                    extra[w]+=1
                    v=root
                peaks.append(v)
            require(sum(root.head.n for root in peaks)==n,'wrong original chronology')
            issued.issue(n,peaks)
            pins=[digest(root) for root in peaks]
            history.append([t,raw.at(t).root,n,pins])
            for k in (labels[t-1][0] if labels[t-1] else b'!!local-cap-absent!!',b'!!local-cap-negative!!'):
                lo=max(0,t-5)
                ps=postings.get(k,[])
                wanted=ps[bisect_left(ps,lo):bisect_left(ps,t)]
                proof=query_packet(peaks,k,lo,t)
                require(verify_query(pins,k,lo,t,proof)==[(i,TreeHash.leaf(rows[i])) for i in wanted],
                        'different original return or native historical proof')
                counts['protected_windows']+=1
            start=n
    except TimeoutError:
        (folder/'partial.json').write_text(json.dumps(dict(completed_raw=history[-1][0] if history else 0,
              completed_epochs=len(history),counts=counts,full_nodes=len(full.a),issued_nodes=len(issued.a)),indent=2)+'\n')
        raise
    finally:
        signal.alarm(0)
    identity=sha256(encode([b'ATS-local-cap-one',case,policy,history])).digest()
    full.write(folder/'full.rows',identity)
    issued.write(folder/'issued.rows',identity)
    (folder/'authorized.cbor').write_bytes(encode(history))
    controls={}
    for arm,directory in (('posting',BLOCK/case),('posting-reuse',BLOCK/'reuse'/case)):
        report=json.loads((directory/'report.json').read_bytes())
        require(report['occurrences']==len(leaves) and report['raw']==len(rows) and
                report['calendar']==len(history),'different published control inputs')
        controls[arm]={k:report[k] for k in ('full_nodes','issued_nodes','full_bytes','issued_bytes')}
    result=dict(case=case,raw=len(rows),occurrences=len(leaves),distinct_keys=len(postings),epochs=len(history),
                actual_caps='ceil(log2(size))+1', counts=counts,extra_splits_hist=extra,height_slack_hist=slack,
                full_nodes=len(full.a),issued_nodes=len(issued.a),full_bytes=(folder/'full.rows').stat().st_size,
                issued_bytes=(folder/'issued.rows').stat().st_size,source=source,policy=policy.hex(),
                original_time_roots=sha256(encode([(t,h,n) for t,h,n,_ in history])).hexdigest(),
                catalogue_identity=identity.hex(),controls=controls,wall_seconds=perf_counter()-begin,
                process_seconds=process_time()-clock)
    (folder/'report.json').write_text(json.dumps(result,indent=2)+'\n')
    print(case,len(leaves),len(full.a),len(issued.a),counts,controls,flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cases',nargs='+')
    parser.add_argument('--timeout',type=int,default=225)
    args=parser.parse_args()
    for case in args.cases:
        track(case,args.timeout)
