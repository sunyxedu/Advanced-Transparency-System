"""Recover and hash the exact all-keyed-window mean minimizer using the native triangular DP."""

import argparse
from pathlib import Path
from struct import pack,iter_unpack
import subprocess
import json
from time import perf_counter

from check_pascal_range_index import dataset
from check_snapshot_hash_archive import source_frames
from range_endpoint_weights import WorkNode,all_keyed,knuth,layout,weighted_cost


def run(case,end,program,out):
    raw,labels,calendar=dataset(case,end)
    rows=sorted(row for part in source_frames(raw,labels,calendar) for row in part)
    first,last=all_keyed([(k,p) for k,p,_ in rows])
    n=len(rows)
    start=perf_counter()
    data=b'RWcost01'+pack('>I',n)+b''.join(pack('>QQ',a,b) for a,b in zip(first,last,strict=True))
    result=subprocess.check_output([program],input=data)
    elapsed=perf_counter()-start
    assert result[:8]==b'RWtree01' and len(result)==16+4*(n-1)
    minimum=int.from_bytes(result[8:16],'big')
    splits=(k for k, in iter_unpack('>I',result[16:]))
    def decode(i,j):
        if j==i+1:
            return WorkNode(i,j)
        k=next(splits)
        assert i<k<j
        return WorkNode(i,j,decode(i,k),decode(k,j))
    shape=decode(0,n)
    assert next(splits,None) is None
    exact=layout(rows,shape)
    assert weighted_cost(exact,first,last)==minimum
    if n<=1000:
        assert knuth(first,last)[0]==minimum
    report=dict(case=case,source_records=len(raw),tuples=n,windows=sum(first),optimum=minimum,
                mean=minimum/sum(first),worst_interval=shape.summary.hidden,worst_point=shape.summary.height,
                root=exact.digest.hex(),triangular_cost_and_split_bytes=12*n*(n+1)//2,
                optimize_and_receive_seconds=elapsed)
    (out/(case+str(len(raw))+'-unbounded-mean.json')).write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre','large'))
    p.add_argument('--end',type=int)
    p.add_argument('--out',type=Path,default=Path('tmp/pascal-ranges-2026-11-22'))
    p.add_argument('--program',type=Path,default=Path('tmp/pascal-ranges-2026-11-22/range-weighted-optimum'))
    a=p.parse_args()
    print(json.dumps(run(a.case,a.end,a.program,a.out),sort_keys=True))
