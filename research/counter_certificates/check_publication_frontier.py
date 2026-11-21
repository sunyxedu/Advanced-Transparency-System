"""Price two-stage proof calendars using disclosed bytes from independently verified original intervals."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import cbor2

import block_catalogue as cat
from check_ct_certified_service import policy
import checkpoint_manifest as cm
from proof_publications import audit,online,optimal
from source_public_sample import load


def words(n):
    return (n+31)//32


def map_cost(block,record):
    keys=block.keys
    candidates=set(keys)
    if not keys or keys[0]>0: candidates.add(0)
    for a,b in zip(keys,keys[1:]):
        if a+1<b: candidates.add(a+1)
    if keys and keys[-1]+1<1<<256: candidates.add(keys[-1]+1)
    return max(words(len(cbor2.dumps([record.wire(),block.open(k)],canonical=True))) for k in candidates)


def run(a):
    policy_id=sha256(a.wasm.read_bytes()).digest()
    report=[]
    with policy(a.reader,a.wasm,policy_id) as project:
        for p in a.corpora:
            data=p.read_bytes()
            sample=load(data,a.verifier,a.ct_log)
            labels=[]
            for i in range(0,len(sample.rows),256):
                labels.extend(project(sample.rows[i:i+256]))
            h=(2+max(sample.end,sum(len(set(xs)) for xs in labels))).bit_length()
            cases=[]
            for batch in a.batch_sizes:
                r=[]; flat=[]; indexed=[]
                for pos in range(0,len(labels),batch):
                    raw=sample.rows[pos:pos+batch]
                    m,rows=cm.make(policy_id,sample.base+pos,raw,labels[pos:pos+batch])
                    index=cat.Map(rows)
                    rec=cat.Record(len(r)+1,m.base,m.count,len(rows),bytes(32),index.tree.root())
                    r.append(words(sum(len(cbor2.dumps(row,canonical=True)) for row in raw)))
                    flat.append(words(len(cbor2.dumps([m.statement(),b"".join(m.roots),m.entries()],canonical=True))))
                    indexed.append(map_cost(index,rec))
                for fmt,w in (("flat",flat),("catalogue",indexed)):
                    for factor in (1,4,16):
                        k=h*factor
                        prices=([1]*len(r),[1]*len(r))
                        args=(r,w,*prices,k)
                        ex=optimal(*args)
                        live=online(*args)
                        cases.append(dict(batch=batch,format=fmt,cold_budget_words=k,epochs=len(r),raw_words=sum(r),
                                          normalized_words=sum(w),ordered_weights=all(x>=y for x,y in zip(r,w)),
                                          exact_sources=len(ex.source),exact_directories=len(ex.directory),exact_cost=ex.cost,
                                          online_cost=live.cost,exact_peak_tail=audit(ex,*args),online_peak_tail=audit(live,*args)))
            report.append(dict(corpus=sha256(data).hexdigest(),base=sample.base,end=sample.end,assumed_synced_at_start=True,
                               queried_original_prefixes="every batch boundary",levels=cases))
    return dict(policy=policy_id.hex(),prices="one per source or directory publication",charged_unit="32 bytes",
                excluded="shared paths, receipt bytes, output payloads, parsing time and base packet framing",windows=report)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for f in ("verifier","reader","wasm"):
        p.add_argument(f,type=Path)
    p.add_argument("corpora",type=Path,nargs="+")
    p.add_argument("--ct-log",choices=("sabre","argon"))
    p.add_argument("--batch-sizes",type=int,nargs="+",default=(1,16))
    a=p.parse_args()
    if not all(i>0 for i in a.batch_sizes): p.error("source batches must have positive length")
    print(json.dumps(run(a),indent=2))
