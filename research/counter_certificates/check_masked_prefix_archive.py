"""Compare exact calendar anchors and cross-frequency evaluation against the same signed field-word input."""

from array import array
from collections import defaultdict
import json,os
from random import Random
from statistics import median
from time import process_time_ns
from disk_prefix_moments import Packed
from packed_masked_prefix import PackedOptimal,save
from masked_prefix_archive import OptimalArchive,minimum_slowdown,ragged,selected
from prefix_moment_archive import ROOT,P,G,transform


def trials(x,cuts,r,gold):
    times=[];raw=[];reads=[];groups=[]
    for t in cuts:
        rep=[]
        for _ in range(5):
            start=process_time_ns();v,w=x.prefix(t,r);rep.append((process_time_ns()-start)/1000)
        assert v==gold[t,r];times.append(median(rep));raw.append(w['raw_cells']);reads.append(w['stored_cells']);groups.append(w['groups'])
    return dict(median_us=median(times),worst_us=max(times),max_raw=max(raw),max_cached=max(reads),max_anchor_groups=max(groups))


def main():
    if hasattr(os,'sched_getaffinity'):os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    archive=json.loads((ROOT/'go-archive.json').read_bytes());n=archive['original_records'];cap=archive['cap']
    with Packed(ROOT/'go-linear.mom') as p:rows=p.read(0,n)
    rng=Random(351);small=array('Q',(rng.randrange(P) for _ in range(680)));checked=0
    for calendar in (range(1,681),sorted(rng.sample(range(1,681),51))):
        g=[0,1,2,3,5,5,9,11,15,19,21,35,35]
        a=OptimalArchive(small,calendar,g);b=OptimalArchive(small,calendar,g,slow=True)
        assert a.values==b.values
        for _ in range(123):
            t=rng.choice(calendar);r=rng.randrange(len(g)+1)
            v,c=a.prefix(t,r);assert v==transform(small[:t],0,0,r) and (not r or c['raw_cells']<=g[r-1]);checked+=1
    degrees=(1,4,16,64,256,512);out={}
    for label,cal in [('all',range(1,n+1)),('actual',archive['calendar'])]:
        if label=='all':c,size=minimum_slowdown(n,cap,n)
        else:
            def count(c):
                total=0
                for j in range(cap):
                    prev=0
                    for t in cal:
                        if t-prev>c*(j+1):total+=1;prev=t
                return total
            c=next(v for v in range(n+1) if count(v)<=n);size=count(c)
        budgets=[c*(j+1) for j in range(cap)]
        begin=process_time_ns();x=OptimalArchive(rows,cal,budgets);build=(process_time_ns()-begin)/1e9
        assert x.field_words==size
        cuts=archive['cuts'] if label=='all' else list(cal[::13])+[cal[-1]]
        gold={(t,r):transform(rows[:t],0,0,r) for t in cuts for r in degrees}
        f=ROOT/('go-optimal-'+label+'.mom');save(x,f)
        with PackedOptimal(f) as packed:
            query={r:trials(packed,cuts,r,gold) for r in degrees}
        out[label]=dict(C=c,field_words=size,prior_integer_C_words=sum(n//(1+(c-1)*(j+1)) for j in range(cap)) if label=='all' and c else count(c-1) if label=='actual' and c else None,
                time_index_words=size if x.ends is not None else 0,packed_bytes=f.stat().st_size,
                batched_build_seconds=build,queries=query)
    out['small_oracles']=checked
    (ROOT/'optimal-history.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n')
    print([(k,out[k]['C'],out[k]['field_words']) for k in ('all','actual')])


if __name__=='__main__':main()
