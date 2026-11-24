"""Measure file space, bytes read and reconstruction work for the same original historical source prices."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryFile
from time import process_time

from check_history_price_source import AREA
from check_named_prefix_patricia import inputs,calendar
from historical_raw_prices import Archive
from packed_digit_runs import require
from reader_raw_cover import read_cover
from seekable_raw_prices import DiskArchive,pack_archive


def run(case,n,cadence):
    rows,labels,_,source,_,mapper=inputs(case,n)
    dates=calendar(case,n,cadence)
    expected=[source.tree.at(t).root for t in dates]
    rng=Random(8252)
    tasks=[(t,{rng.randrange(t) for _ in range(3)},rng.randrange(t)) for t in dates]
    previous={}
    refs=[]
    for i,row in enumerate(rows):
        tags={(slot,row[start:start+12]) for slot,start in enumerate((0,len(row)//2,max(0,len(row)-12)))
              if len(row)>=12}
        refs.append(tuple(sorted({previous[k] for k in tags if k in previous and i-previous[k]>16})))
        for k in tags:
            previous[k]=i
    modes={}
    for name,cascade in [('binary',False),('cascade',True)]:
        bank=Archive(cascade=cascade,keep_payloads=False)
        start=process_time()
        for row,options in zip(rows,refs):
            bank.append(row,references=options)
        build=process_time()-start
        start=process_time()
        blob=pack_archive(bank)
        packed=process_time()-start
        options=sum(len(d) for d in bank.options)
        with TemporaryFile() as file:
            file.write(blob);file.flush()
            disk=DiskArchive(file)
            header=disk.read_bytes
            qbytes=qreads=maxbytes=0
            cost_hash=sha256()
            start=process_time()
            for (t,need,h),root in zip(tasks,expected):
                b0=disk.read_bytes;r0=disk.reads
                old=disk.query(t,need)
                require(old.root.digest==root,'seekable price archive returned another original tree')
                fee=old.cost(h)
                cost_hash.update(fee.to_bytes(8,'big'))
                maxbytes=max(maxbytes,disk.read_bytes-b0)
                qbytes+=disk.read_bytes-b0;qreads+=disk.reads-r0
            elapsed=process_time()-start
            rebuild=[]
            for j in sorted({0,len(tasks)//2,len(tasks)-1}):
                t,need,h=tasks[j]
                cached=bank.query(t,need)
                q=disk.query(t,need)
                for cutoff in (0,min(h,512)):
                    wire=q.encode(cutoff)
                    require(wire==cached.encode(cutoff),'disk candidate changed physical original packet')
                    results=read_cover(t,cutoff,expected[j],wire)
                    require(need.issubset(results) and all(rows[p]==v for p,v in results.items()),'incorrect signed body')
                    rebuild.append(len(wire))
        modes[name]=dict(packed_bytes=len(blob),raw_bytes=sum(map(len,rows)),metadata_bytes=len(blob)-sum(map(len,rows)),
            offers=options,retained_encoded_payload_bytes=0,prepare_cpu=build,pack_cpu=packed,
            header_bytes=header,quote_cpu=elapsed,average_quote_local_bytes=qbytes/len(tasks),
            peak_quote_local_bytes=maxbytes,average_preads=qreads/len(tasks),verified_packets=rebuild,
            fees_sha256=cost_hash.hexdigest())
        print(case,name,len(blob),round(qbytes/len(tasks)),round(elapsed,4),flush=True)
    require(modes['binary']['fees_sha256']==modes['cascade']['fees_sha256'],'local price controls disagree')
    AREA.mkdir(parents=True,exist_ok=True)
    (AREA/(case+'-seekable-prices.json')).write_text(json.dumps(dict(raw=n,issuer_size=source.signed_size,
            root=expected[-1].hex(),releases=len(dates),mapper_seconds=mapper,modes=modes),indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre','argon'))
    a=p.parse_args()
    run(a.case,{'go':49152,'sabre':8192,'argon':24576}[a.case],0 if a.case=='go' else 32)
