"""Restore untrusted snapshot caches and recheck old keyed responses with unchanged native verifiers."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from time import perf_counter

from check_pascal_range_index import dataset
from check_snapshot_hash_archive import source_frames
from cover_digest_store import load,save
from covering_history import Material
from snapshot_hash_archive import read


def run(case,end,out):
    raw,names,calendar=dataset(case,end)
    rows=[row for batch in source_frames(raw,names,calendar) for row in batch]
    covers=Material(rows,calendar[-1])
    report={}
    for threshold in (1,4,8,16,32,128,1<<30):
        data=save(covers,threshold)
        f=out/(case+'-b'+str(threshold)+'.archive')
        f.write_bytes(data)
        now=perf_counter()
        store=load(f.read_bytes(),raw,sha256(data).digest(),terminal_size=calendar[-1])
        restore=perf_counter()-now
        assert store.catalogue.root()==covers.catalogue.root()
        checks=cost=maximum=0
        rng=Random(879)
        for band,original,restored in zip(store.bands,covers.layouts,store.layouts,strict=True):
            for _ in range(32):
                key=(rng.choice(covers.rows)[0] if rng.randint(0,3) else 0)
                pin=rng.randint(band.first,band.size)
                l,r=sorted((rng.randrange(pin+1),rng.randrange(pin+1)))
                qs=[(key,l,r,bool(rng.getrandbits(1)))]
                actual=restored.prove(qs,raw)
                assert actual==original.prove(qs,raw) and read(band,qs,actual)==read(band,qs,original.prove(qs,raw))
                assert restored.hashes<=2*(threshold-1)
                checks+=1;cost+=restored.hashes;maximum=max(maximum,restored.hashes)
        report[threshold]=dict(file_bytes=len(data),hash_pool_bytes=len(data)-16-int.from_bytes(data[8:16],'big'),
              retained_cells=sum(len(v.lookup) for v in store.layouts),bands=len(store.bands),
              total_rank_refs=sum(v.count for v in store.layouts),raw_occurrences=len(rows),raw_records=calendar[-1],
              restore_seconds=restore,formal_max_per_window=min(2*(threshold-1),max(max(0,v.count-1) for v in store.layouts)),
              checked_windows=checks,observed_max=maximum,observed_sum=cost,sha256=sha256(data).hexdigest())
    (out/(case+'-digest-store.json')).write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    return {k:(v['file_bytes'],v['observed_max']) for k,v in report.items()}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre','large'))
    p.add_argument('--end',type=int)
    p.add_argument('--out',type=Path,default=Path('tmp/history-layout-2026-11-22/cover-files'))
    a=p.parse_args();a.out.mkdir(exist_ok=True,parents=True)
    print(json.dumps(run(a.case,a.end,a.out)))
