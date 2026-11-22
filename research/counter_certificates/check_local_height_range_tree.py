"""Measure all native subtrees, endpoints and admissible key windows after balanced suffix selection."""

import argparse
import json
from math import comb,log2
from pathlib import Path

from check_pascal_range_index import dataset
from check_snapshot_hash_archive import source_frames
from ct_cold_disclosure import TreeHash
from local_height_range_tree import available,build
from pascal_range_index import Layout,exact_height
from pascal_window_cost import real_complete


def local(node):
    maximum=(0,0,0)
    def walk(v):
        nonlocal maximum
        if v.left is None:
            return 0
        height=1+max(walk(v.left),walk(v.right))
        maximum=max(maximum,(height/log2(v.count),height,v.count))
        return height
    height=walk(node)
    return dict(point_height=height,max_local_height_over_log_size=maximum[0],attaining_height=maximum[1],attaining_size=maximum[2])


def test():
    checked=0
    for h in range(25,85):
        for l in range((h+3)//4,h-(h+3)//4+1):
            assert available(l,h-l)>=1<<min(l,h-l)
            checked+=1
    for n in (1,2,17,105,525,3010):
        rows=[(i,i,TreeHash.leaf(i.to_bytes(4,'big'))) for i in range(n)]
        layout,h,total=build(rows)
        assert layout.worst_interval()[0]<=h and layout.count==n and total>=n
    return dict(noncentral_geometries=checked,examples=6)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('large','test'))
    a=p.parse_args()
    if a.case=='test':
        print(json.dumps(test()))
    else:
        raw,labels,calendar=dataset('large',None)
        rows=sorted(item for frame in source_frames(raw,labels,calendar) for item in frame)
        result,h,slots=build(rows)
        r=dict(coordinates=len(rows),target_height=h,exact_global_range=exact_height(len(rows)),capacity=slots,
               unrestricted_central=comb(h,h//2),maximum_actual_range=result.worst_interval()[0],
               actual_historical_key_ranges=real_complete(result.keys,result.directions())[0],shape=local(result.root))
        # Internal geometry becomes significant asymptotically; this source fits within 24 levels.
        r['large_horizons']={k:[available(k//2,k-k//2),comb(k,k//2)] for k in (30,64,128,256)}
        print(json.dumps(r))
