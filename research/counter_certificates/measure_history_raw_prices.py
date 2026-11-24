"""Time exact earlier RFC quotes with archived dictionary descriptions on signed CT and sumdb inputs."""

import argparse
from bisect import bisect_left
from collections import Counter,defaultdict
from hashlib import sha256
import json
from random import Random
from time import process_time

from check_history_price_source import AREA
from check_named_prefix_patricia import inputs,calendar
from historical_raw_prices import Archive
from reader_raw_cover import RawCover,read_cover
from reader_record_prices import compile_prices
from packed_digit_runs import require


class ScanPrices:
    def __init__(self,base,n):
        self.archive=base
        options=base.options[:n]
        self.table=compile_prices([len(v[0][1]) for v in options],
                    [(i,(source,),len(code)) for i,v in enumerate(options) for source,code in v[1:]])

    def cost(self,a,b):
        return 1+self.table[a,b]

    def encode(self,a,b):
        return self.archive.frame(a,b)


def run(case,n,w):
    raw,labels,_,sample,_,mapping=inputs(case,n)
    dates=calendar(case,n,w)
    positions=defaultdict(list)
    for p,names in enumerate(labels):
        for k in set(names):
            positions[k].append(p)
    hot=max(positions,key=lambda k:(len(positions[k]),k))
    keys=sorted(positions)
    rng=Random(33014)
    queries=[]
    for t in dates:
        needed=set()
        for k in (hot,rng.choice(keys)):
            ps=positions[k]
            needed.update(ps[bisect_left(ps,max(0,t-16)):bisect_left(ps,t)])
        queries.append((t,needed,[0,t//4,t//2,t]))
    previous={}
    refs=[]
    for i,row in enumerate(raw):
        # Generic byte-sample offers in addition to short-distance dictionary candidates.
        tags={(offset,row[p:p+12]) for offset,p in enumerate((0,len(row)//2,max(0,len(row)-12))) if len(row)>=12}
        refs.append(tuple(sorted({previous[k] for k in tags if k in previous and i-previous[k]>16})))
        for k in tags:
            previous[k]=i
    result={}
    for mode in ('binary','cascade'):
        start=process_time()
        store=Archive(cascade=mode=='cascade')
        for p,row in enumerate(raw):
            store.append(row,references=refs[p])
        build=process_time()-start
        start=process_time()
        snapshots=[store.root(t) for t in dates]
        indexing=process_time()-start
        require(all(root.digest==sample.tree.at(t).root for root,t in zip(snapshots,dates)),'wrong external raw tree')
        start=process_time()
        evaluations=[];copied=0
        for t,need,hs in queries:
            cover=store.query(t,need)
            evaluations.append([cover.cost(h) for h in hs])
            copied+=cover.copied
        lookup=process_time()-start
        repeats=0
        start=process_time()
        for _ in range(9):
            for (t,need,hs),wanted in zip(queries,evaluations):
                cover=store.query(t,need)
                require([cover.cost(h) for h in hs]==wanted,'unstable history tariffs')
                repeats+=1
        warm=(process_time()-start)/9
        sha=sha256(str(evaluations).encode()).hexdigest()
        result[mode]=dict(build_cpu=build,source_view_cpu=indexing,query_cpu=lookup,repeat_batch_cpu=warm,
                          answer_sha256=sha,copied=copied,rebates=store.credits.events,catalogue_entries=store.credits.entries,
                          perfect_nodes=len(store.perfect),compressed_descriptions=sum(len(d) for opts in store.options for _,d in opts))
        print(case,mode,result[mode],flush=True)
        if mode=='cascade':
            checked=[]
            for j in sorted({0,len(dates)//2,len(dates)-1}):
                t,needed,hs=queries[j]
                start=process_time();model=ScanPrices(store,t)
                cold=RawCover(raw[:t],needed,record_model=model)
                ref_cpu=process_time()-start
                old=store.query(t,needed)
                sizes=[]
                for h in hs:
                    msg=old.encode(h)
                    require(msg==cold.encode(h),'different oracle or physical source packet')
                    decoded=read_cover(t,h,sample.tree.at(t).root,msg)
                    require(needed.issubset(decoded) and all(raw[i]==v for i,v in decoded.items()),'wrong original body')
                    sizes.append(len(msg))
                checked.append(dict(n=t,reference_cpu=ref_cpu,required=len(needed),wire_bytes=sizes))
            result['reference']=checked
    require(result['binary']['answer_sha256']==result['cascade']['answer_sha256'],'cascade changed an original quote')
    AREA.mkdir(exist_ok=True,parents=True)
    (AREA/(case+'-price-history.json')).write_text(json.dumps(dict(rows=n,dates=len(dates),mapper_cpu_or_wall=mapping,
        signed_size=sample.signed_size,merkle_root=sample.tree.at(n).root.hex(),data=result),indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre','argon'))
    a=p.parse_args()
    run(a.case,{'go':49152,'sabre':8192,'argon':24576}[a.case],0 if a.case=='go' else 32)
