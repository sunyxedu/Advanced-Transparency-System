"""Verify rotation savings and exact unconstrained endpoint-weight optima before comparing real sources."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random

from check_binary_batch_optimum import shapes
from check_pascal_range_index import dataset,turns
from check_snapshot_hash_archive import source_frames
from ct_cold_disclosure import TreeHash
from pascal_range_index import Layout
from pascal_window_cost import native_directions,real_complete
from range_endpoint_weights import all_keyed,constrained_optimum,knuth,layout as materialize,tune,weighted_cost
from snapshot_hash_archive import Archive


def test():
    rng=Random(233)
    checked=0
    for n in range(1,10):
        for _ in range(6):
            samples=[tuple(sorted((rng.randrange(n),rng.randrange(n)))) for j in range(13)]
            p=[0]*n;q=[0]*n
            for a,b in samples:
                p[a]+=1;q[b]+=1
            optimum,_=knuth(p,q)
            measured=[]
            bounded=[]
            from point_range_capacity import best_budgets
            h,t=best_budgets(n)[0]
            for tree in shapes(n):
                paths=turns(tree)
                cost=sum(paths[i][1]+paths[j][0] for i,j in samples)
                assert cost==sum(first*rc+last*lc for (lc,rc),first,last in zip(paths,p,q))
                measured.append(cost)
                if max(l+r for l,r in paths)<=h and max(paths[i][1]+paths[j][0] for i in range(n) for j in range(i,n))<=t:
                    bounded.append(cost)
                checked+=1
            assert min(measured)==optimum
            _,exact_fee,_=constrained_optimum(p,q,h,t)
            assert min(bounded)==exact_fee
            rows=[(0,i,TreeHash.leaf(bytes([i]))) for i in range(n)]
            layout,stats=tune(rows,p,q)
            assert optimum<=stats['optimized_objective'] and weighted_cost(layout,p,q)==stats['optimized_objective']
    return dict(actual_tree_workload_comparisons=checked)


def measured(case,end,out):
    raw,labels,calendar=dataset(case,end)
    frames=source_frames(raw,labels,calendar)
    arc=Archive()
    for stop,batch in zip(calendar,frames,strict=True):
        arc.publish(stop,batch)
    rows=sorted(row for frame in frames for row in frame)
    keys=[(k,p) for k,p,_ in rows]
    p,q=all_keyed(keys)
    target,metrics=tune(rows,p,q)
    info,witnesses=real_complete(keys,target.directions())
    assert info['total_hidden']==metrics['optimized_objective'] and info['windows']==sum(p)
    native=native_directions(arc.snapshot(len(calendar)))
    compared={'original_flat':real_complete(keys,native)[0]}
    for k in ('rfc','pascal','exact'):
        other=Layout(rows,k)
        compared[k]=real_complete(keys,other.directions())[0]
    minimum=knuth(p,q)[0] if len(rows)<=1000 else None
    bounded=None
    if len(rows)<=1000:
        tree,fee,states=constrained_optimum(p,q,metrics['point'],metrics['range_limit'],state_limit=1_000_000)
        best=materialize(rows,tree)
        assert minimum<=fee<=metrics['optimized_objective'] and weighted_cost(best,p,q)==fee
        bounded=dict(total_hidden=fee,mean=fee/sum(p),states=states,root=best.digest.hex())

    report=dict(case=case,occurrences=len(rows),queries=sum(p),budgets=metrics,source_end=calendar[-1],
                attained=info,unconstrained_exact_minimum=minimum,hard_cap_exact_minimum=bounded,controls=compared,optimized_root=target.digest.hex())
    (out/(case+str(calendar[-1])+'-weights.json')).write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('test','go','sabre','large'))
    p.add_argument('--end',type=int)
    p.add_argument('--out',type=Path,default=Path('tmp/pascal-ranges-2026-11-22'))
    a=p.parse_args()
    print(json.dumps(test() if a.case=='test' else measured(a.case,a.end,a.out),sort_keys=True))
