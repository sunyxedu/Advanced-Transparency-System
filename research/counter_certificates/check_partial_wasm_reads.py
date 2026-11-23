"""Profile the exact original scalar Wasm translation and replay its entire stream with unobserved blocks erased."""

from hashlib import sha256
from pathlib import Path
from time import perf_counter
import json

import external_prefix_caps as caps
from check_shared_native_histories import obtain
from partial_wasm_guard import ROOT,evaluate


def masks(rows,seen):
    result=[];at=0
    for raw in rows:
        row=bytearray((len(raw)+64)//64)
        for i in range(len(raw)):
            j=at+i
            if seen[j>>3] & (1<<(j&7)):row[(1+i)//64]=1
        result.append(bytes(row));at+=len(raw)
    return result


def erased(rows,plans):
    return [bytes(x if mark[(i+1)//64] else 0 for i,x in enumerate(row)) for row,mark in zip(rows,plans,strict=True)]


def run(case,n):
    s=obtain(case,n);rows=list(s.raw);check=ROOT/case/'guard'/'check'
    start=perf_counter();labels,observed=evaluate(check,rows);seconds=perf_counter()-start
    assert labels==list(map(set,s.labels))
    mask=masks(rows,observed);partial=erased(rows,mask)
    checked,_=evaluate(check,partial,mask)
    assert checked==labels
    accessed=sum(b.bit_count() for b in observed)
    required=sum(sum(v) for v in mask)
    amounts=dict(records=n,original_bytes=sum(map(len,rows)),observed_bytes=accessed,observed_blocks=required,
                 raw_blocks=sum(map(len,mask)),empty_reads=sum(not any(v) for v in mask),
                 skippable_prefix_blocks=sum(next((i for i,b in enumerate(v) if b),len(v)) for v in mask),
                 hidden_data_bytes=sum(sum(not m[(i+1)//64] for i in range(len(raw))) for raw,m in zip(rows,mask)),
                 profile_seconds=seconds,labels_sha256=sha256(caps.encode([sorted(x) for x in labels])).hexdigest())
    home=ROOT/(case+str(n));home.mkdir(parents=True,exist_ok=True)
    (home/'reads').write_bytes(caps.encode(mask));(home/'profile.json').write_text(json.dumps(amounts,indent=2)+'\n')
    print(case,n,amounts,flush=True)


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=('go','sabre'));p.add_argument('n',type=int)
    a=p.parse_args();run(a.case,a.n)
