"""Resolve the dual and selective geometry issuances for the first ambiguous Go group after the affirmed size-144 state."""

import argparse
import json
from pathlib import Path
import subprocess

from check_flat_sorted_source import env
import external_prefix_caps as caps
from ct_semantic_index import verified_journal
import dual_issuer_views as dual
import direct_geometry_source as gd
from margin_source import AREA
from original_extension_indexes import build_case
from packed_digit_runs import require


def issue(threads):
    base=AREA/'extension'
    s=build_case('go',189,folder=base)
    folder=AREA/'go189';d=folder/'dual';d.mkdir(exist_ok=True,parents=True)
    prior=dual.AREA/'go144-from-128/receipt'
    previous_sig=caps.decode((base/'go/144/signed').read_bytes())
    old=dual.authorise(s.trust,s.images,s.host,prior,previous_sig,s.notes)
    job,expected,tree,rows=dual.build_job(s,old.epochs,old)
    (d/'input').write_bytes(job)
    parents=[s.receipts['ordinary'],s.receipts['grouped'],prior]
    for action,end in (('execute','executed'),('prove','receipt')):
        out=d/end
        if action=='prove' and out.exists():
            require(verified_journal(s.host,dual.APPROVED,out)==expected.wire(),'changed on-disk dual proof')
            continue
        args=['succinct'] if action=='prove' else []
        with (d/(action+'.log')).open('w') as log:
            subprocess.run([s.host,action,dual.AREA/'guest.bin',d/'input',out,*args,*parents],env=env(Path('tmp'),threads),
                           stdout=log,stderr=log,check=True)
    pinned=dual.authorise(s.trust,s.images,s.host,d/'receipt',s.signature,s.notes)
    require(pinned==expected and (d/'executed').read_bytes()==expected.wire(),'incorrect incremental native view')
    dual.verify_views(pinned,rows,dual.prove_views(tree,range(len(rows))))
    print('accepted genuine dual original issuance',pinned.epochs,pinned.n,flush=True)
    result=None;directory=folder/'direct'
    for op in ('prepare','execute','prove','verify'):
        if op=='prove' and (directory/'receipt').exists():continue
        result=gd.issue(s,d/'receipt',directory,op,threads=threads)
    require(result.authority is not None,'unverified geometry source')
    stats=dict(carry=(base/'go/189/published/5/source.receipt').stat().st_size,native_sizes=[v.stat().st_size for v in parents[:2]],
        dy=(d/'receipt').stat().st_size,direct=result.receipt.stat().st_size,original_rows=pinned.n,
        old_native_heads=len(rows),sparse_work=result.work)
    (folder/'resolved.json').write_text(json.dumps(stats,indent=2)+'\n');print(stats,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--threads',type=int,default=12);args=p.parse_args()
    issue(args.threads)
