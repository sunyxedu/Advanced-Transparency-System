"""Check old native ranges, every subtree's local height, and PMA occupancy under a suffix-bounded master."""

from pathlib import Path
import json
from math import log2
from random import Random

from check_pascal_range_index import dataset
from check_snapshot_hash_archive import source_frames
from local_height_range_tree import geometry
from pascal_packed_archive import PackedArchive,SlotTree,_parent
from snapshot_hash_archive import read


class LocalArchive(PackedArchive):
    def __init__(self,cutoff):
        self.cutoff=cutoff
        super().__init__()

    def _slot_geometry(self,capacity):
        root,self.horizon,_=geometry(capacity,lambda i:SlotTree(i,i+1),_parent,self.cutoff)
        return root


def run():
    raw,labels,ends=dataset('large',None)
    batches=source_frames(raw,labels,ends)
    result={}
    for cutoff in (4,24):
        rng=Random(652)
        store=LocalArchive(cutoff)
        by_key={}
        joins=gap=tests=0
        height_ratio=0.0
        seen={}
        def measure(node):
            nonlocal height_ratio
            if node is None:
                return (0,0,0,0)
            key=id(node)
            if key in seen:
                return seen[key]
            if node.left is None:
                val=0,0,0,0
            else:
                h,l,r,c=measure(node.left);hh,ll,rr,cc=measure(node.right)
                val=max(h,hh)+1,max(l+1,ll),max(r,rr+1),max(1+c,1+cc,r+ll)
                height_ratio=max(height_ratio,val[0]/log2(node.count))
            seen[key]=val
            return val
        for t,(end,batch) in enumerate(zip(ends,batches,strict=True),1):
            head=store.publish(end,batch)
            joins+=store.work[-1]['internal_hashes']
            x=0
            for item in store.cells:
                x=x+1 if item is None else 0
                gap=max(gap,x)
            for k,p,_ in batch:
                by_key.setdefault(k,[]).append(p)
            shape=measure(head.page)
            assert shape[3]<=store.horizon
            if t%19==0 or t==len(ends):
                for key in sorted(by_key)[::max(1,len(by_key)//30)]:
                    old=rng.randrange(1,t+1)
                    n=ends[old-1]
                    a,b=sorted((rng.randrange(n+1),rng.randrange(n+1)))
                    q=[(key,a,b,False)]
                    snap=store.snapshot(old)
                    assert read(snap.head,q,snap.prove(q,raw))==(tuple((p,raw[p]) for p in sorted(by_key[key]) if a<=p<b),)
                    tests+=1
        result[cutoff]=dict(releases=len(ends),occurrences=head.count,all_old_native_nodes=len(seen),
            maximum_empty_slot_run=gap,largest_local_height_over_log_size=height_ratio,
            terminal_height=shape[0],terminal_worst_range=shape[3],horizon=store.horizon,
            native_joins=joins,old_window_checks=tests,root=head.digest.hex())
    return result


if __name__=='__main__':
    print(json.dumps(run(),sort_keys=True))
