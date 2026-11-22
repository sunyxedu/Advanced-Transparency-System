"""Check incremental anchor roots at every genuine or experimental historical release and price suffix invalidation."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

from check_snapshot_hash_archive import source_frames
from check_shared_window_service import open128
from measure_run_source_controls import large_source
from original_extension_indexes import build_case
from single_successor_index import Index
from single_successor_source import ROOT
from successor_publication import Archive


def run(case,n):
    if n==49152:s=large_source()
    else:s=open128(case) if n==128 else build_case(case,n)
    ends=[v.size for v in s.views['ordinary'][1:]]
    rows=source_frames(s.raw,s.labels,ends)
    a=Archive(measure_optimal=True);opened=[]
    totals=Counter();cases=[]
    for size,batch in zip(ends,rows,strict=True):
        roots=a.publish(batch)
        opened.extend(batch)
        reference=Index(sorted(opened))
        assert roots==(reference.global_tree.root(),reference.occ.root(),reference.term.root())
        assert a.opt_root==reference.optimized[0]
        c=a.costs[-1];cases.append(c)
        for k,v in c.items():
            if isinstance(v,dict):
                for field,amount in v.items():totals[k+'_'+field]+=amount
            else:totals[k]+=v
    # A native prefix or a row point hashes fixed 108/84-byte preimages; an internal binary Merkle join hashes 65 bytes.
    # Terminal hash length depends on whether either key is a sentinel; concrete SHA metering is separate.
    result=dict(case=case,raw_records=n,postings=len(opened),keys=len(a.birth),issuances=len(ends),
                authenticated_issuer_sizes=[v.size for v in s.views['ordinary']] if n!=49152 else [0,16,20,128],
                chronological_per_occurrence_sha_blocks=4,global_per_invalidated_prefix_sha_blocks=2,
                totals=dict(totals),by_issuance=cases)
    dest=ROOT/(case+str(n))
    dest.mkdir(parents=True,exist_ok=True)
    (dest/'incremental.json').write_text(json.dumps(result,indent=2)+'\n')
    print(case,n,result['totals'],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int)
    a=p.parse_args();run(a.case,a.n)
