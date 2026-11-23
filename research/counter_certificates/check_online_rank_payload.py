"""Check the doubling deadlines at every authentic head and serve complete old windows from the online layout."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from time import process_time
import zstandard
from check_four_slot_windows import query_fixture
from check_four_slot_workloads import SAMPLES
from check_named_prefix_patricia import inputs,calendar
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from original_anchor_service import Raw
from online_rank_payload import Log,Publisher,prove,verify,read_log,savings
from packed_digit_runs import require


def count_terms(roots):
    seen=set()
    def visit(v):
        if v and v.ref not in seen:
            seen.add(v.ref)
            for ch in v.children:visit(ch)
    for v in roots:visit(v)
    return len(seen)


def synthetic():
    n=8192
    rows=[i.to_bytes(8,'big') for i in range(n)]
    raw=Raw(rows,[TreeHash.leaf(b) for b in rows]);raw.publish(n)
    pts=[*range(1,1130),*range(5120,8000,2)]
    seq=Publisher(raw);old=None;asked=0;rng=Random(93491);boundaries=[]
    for u,p in enumerate(pts,1):
        seq.append(p)
        assert seq.usage[u]<=u-savings(u)
        if seq.base is not old:
            boundaries.append(u);old=seq.base
        if u&(u-1)==0 or u%271==0 or u==len(pts):
            for count in {u,u//2,max(0,u-1)}:
                top=seq.heads[count];extent=pts[count-1]+1 if count else 0
                root=raw.digest(0,extent) if extent else TreeHash.empty
                intervals=[(0,extent),(extent,extent)]
                for _ in range(9):
                    hi=rng.randrange(extent+1);intervals.append((rng.randrange(hi+1),hi))
                for lo,hi in intervals:
                    for last in (False,True):
                        proof=prove(top,raw,extent,lo,hi,last)
                        original=[(i,rows[i]) for i in pts[:count] if lo<=i<hi]
                        if last:original=original[-1:]
                        held=top.ref if top else None
                        assert verify(held,root,extent,lo,hi,last,caps.decode(caps.encode(proof)))==tuple(original)
                        if original and asked%13==0:
                            forged=caps.decode(caps.encode(proof));forged[2][0]+=b'?'
                            try:verify(held,root,extent,lo,hi,last,forged)
                            except ValueError:pass
                            else:raise AssertionError('accepted a wrong original historical record')
                        asked+=1
    assert len(boundaries)>5 and seq.peak<=13 and len(pts)>2000
    assert all(f.done for f in seq.phases[:-1])
    assert count_terms(seq.heads)<20*len(pts)
    print('prefix lengths',len(pts),'scheduled activations',boundaries,'window checks',asked,
          'retained native terms',count_terms(seq.heads))


def genuine(case,width):
    n=SAMPLES[case]
    rows,labels,leaves,sample,trust,_=inputs(case,n)
    dates=calendar(case,n,width)
    _,_,views,records=query_fixture(case,width)
    log=Log(Raw(rows,leaves));start=0;begin=process_time()
    for e,stop in enumerate(dates,1):
        log.add(stop,labels[start:stop]);start=stop
        require(log.raw.digest(0,stop)==views[e].raw,'changed signed original source')
    cpu=process_time()-begin
    zstandard_rect=zstandard.ZstdCompressor(level=9)
    transmitted=0;digest=sha256();qcpu=process_time()
    for e,size,q,_,expected in records:
        packet=log.response(e,q,sample.tree.at(size));transmitted+=len(zstandard_rect.compress(packet))+3
        found=read_log(log.directory.layout,log.directory.root(e),size,views[e].raw,q,packet)
        require(found==expected,'incorrect genuine old complete, latest or absent answer')
        for p,v in found:digest.update(p.to_bytes(8,'big')+sha256(v).digest())
    query_time=process_time()-qcpu
    result=dict(source=n,root=sample.tree.at(n).root.hex(),signed_size=sample.signed_size,epochs=len(dates),
                keys=len(log.by_key),positions=sum(len(x.positions) for x in log.by_key.values()),
                max_scheduled_steps=max(x.peak for x in log.by_key.values()),
                completed_phases=sum(sum(f.done for f in x.phases) for x in log.by_key.values()),
                distinct_retained_group_terms=sum(count_terms(x.heads) for x in log.by_key.values()),
                directory_bytes=log.directory.packed()['archive_bytes'],
                query_count=len(records),full_zstd_bytes=transmitted,publisher_cpu=cpu,query_cpu=query_time,
                outputs=digest.hexdigest())
    location=Path('tmp/original-anchor-projection-2026-11-23')/(case+str(n))
    location.mkdir(parents=True,exist_ok=True);(location/'online.json').write_text(json.dumps(result,indent=2)+'\n')
    print(case,result,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('--width',type=int,default=32)
    a=p.parse_args()
    if a.case=='synthetic':synthetic()
    else:genuine(a.case,a.width)
