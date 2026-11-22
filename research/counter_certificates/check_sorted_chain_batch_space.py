"""Separate logarithmic native proof paths from whole-history hash storage on unrestricted chains."""

import argparse
import json
from pathlib import Path
from random import Random

from ct_cold_disclosure import TreeHash
from snapshot_hash_archive import occurrence
from weighted_group_dictionary import branch


def append(count,current,leaf):
    return branch(count,current,1,leaf) if count else leaf


def issue(order,spacing):
    saved={}
    value=TreeHash.empty
    for i,v in enumerate(order,1):
        value=append(i-1,value,v)
        if i%spacing==0 and i<len(order):
            saved[i]=value
    return value,saved


def open_batch(order,selected,saved,spacing):
    first=min(selected)
    fence=first-first%spacing
    value=saved[fence] if fence else TreeHash.empty
    for i in range(fence,first):
        value=append(i,value,order[i])
    body=[value] if first else []
    body.extend(order[i] for i in range(first,len(order)) if i not in selected)
    return body,max(0,first-max(fence,1))


def read(n,known,siblings,root):
    if not known or min(known)<0 or max(known)>=n:
        raise ValueError("invalid sorted occurrence selection")
    first=min(known)
    it=iter(siblings)
    if len(siblings)!=(1 if first else 0)+n-first-len(known):
        raise ValueError("incorrect native chain boundary count")
    value=next(it) if first else TreeHash.empty
    for i in range(first,n):
        value=append(i,value,known[i] if i in known else next(it))
    if value!=root:
        raise ValueError("incorrect original sorted chain root")


def run(frames,budgets,deep):
    source={}
    records=[]
    counts=[0]*len(budgets)
    worst=[0]*len(budgets)
    checks=opened=0
    examples={}
    rng=Random(460)
    for epoch,rows in enumerate(frames,1):
        for k,p,h in rows:
            source[k,p]=occurrence(k,p,h)
        order=[source[item] for item in sorted(source)]
        records.append(len(order))
        if not order:
            continue
        if deep:
            groups=[{i for i in range(len(order)) if m>>i&1} for m in range(1,1<<len(order))]
        else:
            groups=[{0},{len(order)-1},{0,len(order)-1}]
            groups.extend({rng.randrange(len(order)) for _ in range(k)} for k in (3,8,32,256))
        for j,T in enumerate(budgets):
            root,saved=issue(order,T+1)
            counts[j]+=len(saved)
            for keys in groups:
                proof,hashes=open_batch(order,keys,saved,T+1)
                assert hashes<=T
                worst[j]=max(worst[j],hashes)
                known={i:order[i] for i in keys}
                read(len(order),known,proof,root)
                if proof and deep and next(iter(keys))==0:
                    try:
                        read(len(order),known,[bytes(32),*proof[1:]],root)
                    except ValueError:
                        pass
                    else:
                        raise AssertionError("changed native chain sibling accepted")
                checks+=1
                opened+=len(keys)
                if keys=={0}:
                    examples[T]=dict(target=0,origin_size=len(order),sent_siblings=len(proof),prover_hashes=hashes,
                                     client_hashes=max(0,len(order)-1),root=root.hex())
    return dict(publications=len(frames),occurrences=len(source),verified_batches=checks,returned_leaves=opened,
                cumulative_explicit_joins=sum(max(0,n-1) for n in records),
                profiles=[dict(budget=t,extra_checkpoint_hashes=count,worst_observed_work=w,
                               storage_upper=len(frames)*(len(source)//(t+1)),first_leaf_example=examples[t])
                          for t,count,w in zip(budgets,counts,worst,strict=True)])


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('test','large'))
    p.add_argument('--src',type=Path,default=Path('tmp/go-scaled-direct-2026-11-22'))
    a=p.parse_args()
    if a.case=='test':
        frames=[[(11-i,i,TreeHash.leaf(bytes([i])))] for i in range(11)]
        return run(frames,(0,1,2,5,11),True)
    import check_scaled_go_trace as original
    from check_snapshot_hash_archive import source_frames
    from scaled_go_direct_source import CALENDAR
    raw,_,labels,_,_,_,_=original.build(a.src,save=False)
    return run(source_frames(raw,labels,CALENDAR),(len(CALENDAR),),False)


if __name__=='__main__':
    print(json.dumps(main(),sort_keys=True))
