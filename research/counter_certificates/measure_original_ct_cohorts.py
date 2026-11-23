"""Check native flat/grouped publication on verified CT prefixes with one real stateful mapper and multiple cadences."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from time import perf_counter

from check_ct_certified_service import policy
from check_shared_window_genesis import config
from ct_cold_disclosure import TreeHash
import checkpoint_manifest as manifest
from measure_cohort_original_layout import original_changes
from measure_cohort_layout_switch import run
from source_public_sample import load


def measure(case,n,out):
    area = out/(case+str(n))
    area.mkdir(parents=True,exist_ok=True)
    bundle = Path('tmp/checkpoint-boundaries-2026-11-19')/(case+str(n)+'.json')
    verify = Path(__file__).resolve().with_name('ct_public_prefix.py')
    sample = load(bundle.read_bytes(),verify,case)
    _,trust,_,wasm,vm,_ = config('sabre')
    assert sample.base==0 and len(sample.rows)==n
    before = perf_counter()
    labels = []
    with policy(vm,wasm,trust.policy) as mapper:
        for start in range(0,n,128):
            labels.extend(mapper(sample.rows[start:start+128]))
    assert len(labels)==n
    leaves = [TreeHash.leaf(row) for row in sample.rows]
    original_seconds = perf_counter()-before
    counts = Counter(k for names in labels for k in set(names))
    summary = dict(log=case,raw=n,signed_records=sample.signed_size,raw_bytes=sum(map(len,sample.rows)),
                   raw_root=sample.tree.at(n).root.hex(),confirmed_signature=True,mapper=trust.policy.hex(),
                   policy_sha256=sha256(wasm.read_bytes()).hexdigest(),original_mapper_and_leaves_seconds=original_seconds,
                   occurrences=sum(counts.values()),keys=len(counts),cadences={},
                   source_scope='signed raw prefix and real chronological policy replay; large auxiliary roots reconstructed')
    for width in (32,128,512):
        dates = set(range(width,n+1,width))|{n}
        if case=='sabre':
            dates.update(v for v in (8,16,56,128,256,464) if v<=n)
        frames = []
        start = 0
        for end in sorted(dates):
            m,payload = manifest.from_leaves(trust.policy,start,leaves[start:end],labels[start:end])
            assert sum(node.ref.count for _,node in payload)==sum(len(set(keys)) for keys in labels[start:end])
            frames.append(m)
            start = end
        trace = [rows for _,_,rows in original_changes(frames)]
        result = run(trace,0.125)
        route_ids = {k:i for i,k in enumerate(sorted({k for rows in trace for k,_,_ in rows}))}
        change_ids = [[route_ids[k] for k,_,_ in rows] for rows in trace]
        (area/f'updates-{width}.json').write_text(json.dumps(change_ids,separators=(',',':')))
        summary['cadences'][width] = result
        (area/'verified.json').write_text(json.dumps(summary,indent=2)+'\n')
        print(case,n,width,len(trace),len(counts),{k:v['created'] for k,v in result['methods'].items()},flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('argon','sabre'));p.add_argument('n',type=int);p.add_argument('out',type=Path)
    a=p.parse_args()
    measure(a.case,a.n,a.out)
