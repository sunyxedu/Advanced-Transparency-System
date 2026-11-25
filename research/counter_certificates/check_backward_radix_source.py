"""Run the exact original CARRY guest, verify its portable proof, and authenticate its old issued cuts."""

from argparse import ArgumentParser
from dataclasses import asdict
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path

import backward_radix_source as source
from check_frequency_bank_source import controls
from check_ordered_catalog_cut_source import stock
from packed_digit_runs import require


def save(path, value):
    path.write_text(json.dumps(value,indent=2)+'\n')


def execute(case,n,threads,negative):
    job=source.prepare(case,n)
    folder=source.AREA/(case+str(n));folder.mkdir(exist_ok=True,parents=True)
    (folder/'input').write_bytes(job.job)
    (folder/'expected').write_bytes(job.expected)
    stats=stock(['execute',source.PROGRAM,folder/'input',folder/'journal',job.original.parent],folder,'execute',threads)
    require((folder/'journal').read_bytes()==job.expected,'independent full-history backward snapshot mismatch')
    external=source.bind(job.expected,job.original.trust,job.original.signed,job.original.notes)
    for cut in job.cuts:
        source.verify_cut(job.expected,cut,source.cut_path(job.history,cut.index))
    rejects=[]
    if negative:
        for label,pos in dict(job.slots,parent_image=8,parent_journal=52).items():
            corrupt=bytearray(job.job)
            if label=='second_index':
                corrupt[pos:pos+4]=corrupt[pos-4:pos]
            else:
                corrupt[pos]^=1
            input_path=folder/('bad-'+label);input_path.write_bytes(corrupt)
            stock(['execute',source.PROGRAM,input_path,folder/(label+'.rejected'),job.original.parent],folder,'reject-'+label,threads,success=False)
            rejects.append(label)
        stock(['execute',source.PROGRAM,folder/'input',folder/'no-origin.rejected'],folder,'reject-no-origin',threads,success=False)
        rejects.append('no-origin')
    prior=controls(case,n)
    f=Path('tmp/frequency-bank-source-2026-11-25')/(case+str(n))/'execution.json'
    if f.exists():
        z=json.loads(f.read_bytes());prior['frequency-bank']={k:z['stats'][k] for k in ('user_cycles','segments')}
    rows=[]
    for cut in job.cuts:
        row=asdict(cut)
        rows.append({k:v.hex() if type(v) is bytes else v for k,v in row.items()})
    report=dict(case=case,n=n,policy=job.original.trust.policy.hex(),parent_image=job.original.trust.raw_image.hex(),
        parent_sha256=sha256(job.original.parent.read_bytes()).hexdigest(),parent_bytes=job.original.parent.stat().st_size,
        image=source.IMAGE.read_text().strip(),data_sha256=sha256(job.job).hexdigest(),input_bytes=len(job.job),
        original_signed_size=external,raw_bytes=sum(map(len,job.records)),journal_sha256=sha256(job.expected).hexdigest(),
        journal_bytes=len(job.expected),issue_history=job.history.root().hex(),cuts=rows,rejected=rejects,execution=stats,
        prior_executions=prior,affinity=sorted(os.sched_getaffinity(0)))
    save(folder/'execution.json',report)
    print(case,n,'execute',stats,'controls',prior,flush=True)


def prove(case,n,threads,*,adapter=source):
    require(case=='sabre' and n==16,'only the approved Sabre16 stock proof is in this experiment')
    job=adapter.prepare(case,n);folder=adapter.AREA/(case+str(n))
    require((folder/'input').read_bytes()==job.job and (folder/'journal').read_bytes()==job.expected,'first execute the final approved image')
    dest=folder/'receipt';pending=folder/'receipt.pending'
    with (folder/'proof.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if dest.exists():
            require(adapter.stock_journal(dest)==job.expected,'existing stock source receipt invalid');return
        if not pending.exists():
            stats=stock(['prove',adapter.PROGRAM,folder/'input',pending,'succinct',job.original.parent],folder,'prove',threads)
            stats.update(affinity=sorted(os.sched_getaffinity(0)),parent_sha256=sha256(job.original.parent.read_bytes()).hexdigest())
            save(folder/'proof.json',stats)
        require(adapter.stock_journal(pending)==job.expected,'unresolved or different original source statement')
        pending.replace(dest)
    print('resolved',case,n,dest.stat().st_size,sha256(dest.read_bytes()).hexdigest(),flush=True)


if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['execute','prove']);p.add_argument('case',choices=['go','sabre']);p.add_argument('n',type=int)
    p.add_argument('--threads',type=int,default=10);p.add_argument('--negative',action='store_true')
    a=p.parse_args()
    if a.action=='execute':
        execute(a.case,a.n,a.threads,a.negative)
    else:
        prove(a.case,a.n,a.threads)
