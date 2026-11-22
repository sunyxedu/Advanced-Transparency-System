"""Compare identical erasure equations using position clusters, general singleton product trees and direct inversion."""

import json,random
from array import array
from statistics import median
from time import perf_counter_ns
from prefix_moment_archive import P,ROOT,transform,restore_positions
from universal_row_repair import Vandermonde


def run():
    rng=random.Random(1201);results=[]
    for n in (1,15,56,300,1024,4096,16384):
        for k in sorted({1,min(n,2),min(n,32),n}):
            length=(n+k-1)//k
            ids=[i+i//length*19 for i in range(n)]
            y=[rng.randrange(P) for _ in ids];v=array('Q',[0])*(ids[-1]+1)
            for i,x in zip(ids,y,strict=True):v[i]=x
            exact=transform(v,0,0,n)
            if n<=300:assert Vandermonde(ids,native=False).solve(exact)==y
            row=dict(n=n,runs=1+sum(b!=a+1 for a,b in zip(ids,ids[1:])))
            for tag,one in [('cluster',False),('generic',True)]:
                times=[]
                for _ in range(3):
                    t=perf_counter_ns();got=restore_positions(ids,exact,singletons=one);times.append(perf_counter_ns()-t)
                    assert list(got)==y
                row[tag+'_us']=median(times)/1000
            results.append(row)
    return results


if __name__=='__main__':
    rows=run();(ROOT/'cluster-cost.json').write_text(json.dumps(rows,indent=2)+'\n')
    print('checked',len(rows),'same-field inversions')
