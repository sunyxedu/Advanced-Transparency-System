"""Execute, validate and optionally prove the source-backed simultaneous batch spine through its real old cuts."""

from argparse import ArgumentParser
from dataclasses import asdict
from hashlib import sha256
import json
import os
from pathlib import Path

import batch_spine_source as source
from batch_spine_service import Archive
from check_backward_radix_source import prove,save
from check_frequency_bank_source import controls
from check_ordered_catalog_cut_source import stock
from packed_digit_runs import require


def execute(case,n,threads,negative):
    job=source.prepare(case,n)
    d=source.AREA/(case+str(n));d.mkdir(parents=True,exist_ok=True)
    (d/'input').write_bytes(job.job);(d/'expected').write_bytes(job.expected)
    st=stock(['execute',source.PROGRAM,d/'input',d/'journal',job.original.parent],d,'execute',threads)
    received=(d/'journal').read_bytes()
    require(received==job.expected,'stock guest differs from independent chronological installation oracle')
    signed=source.bind(received,job.original.trust,job.original.signed,job.original.notes)
    authentic=Archive(1)
    for end,g in zip(job.dates,job.batches,strict=True):authentic.publish(end,g)
    checked=[]
    for c,public in zip(job.cuts,authentic.history.heads,strict=True):
        require(public.wire()==c.head() and public.root==c.root(),'independent public batch-spine source disagrees')
        source.verify_cut(job.expected,c,source.opening(job.history,c.epoch))
        v={k:w.hex() if type(w) is bytes else w for k,w in asdict(c).items()};v['actual_head']=public.root.hex();checked.append(v)
    rejections=[]
    if negative:
        bad={}
        for label,pos in dict(job.slots,parent_image=8,parent_journal=52).items():
            data=bytearray(job.job)
            if label=='second_index':data[pos:pos+4]=data[pos-4:pos]
            else:data[pos]^=1
            bad[label]=bytes(data)
        bad.update(truncated=job.job[:-1],trailing=job.job+b'!')
        for label,wire in bad.items():
            path=d/('bad-'+label);path.write_bytes(wire)
            stock(['execute',source.PROGRAM,path,d/(label+'.rejected'),job.original.parent],d,'reject-'+label,threads,success=False)
            rejections.append(label)
        stock(['execute',source.PROGRAM,d/'input',d/'missing.rejected'],d,'without-original-assumption',threads,success=False)
        rejections.append('missing-genuine-source')
    comparisons=controls(case,n)
    for name,path in [('frequency','frequency-bank-source'),('backward','backward-radix-source')]:
        where=Path('tmp')/(path+'-2026-11-25')/(case+str(n))
        ref=json.loads((where/'execution.json').read_bytes())
        stats=ref.get('execution',ref.get('stats'))
        require((where/'input').read_bytes()[8:]==job.job[8:] and (where/'journal').read_bytes()[8:104]==received[8:104],
                'different original image, signed-source journal or normalized fields in older control')
        recorded=ref.get('parent_sha256')
        if recorded is None and (where/'verified.json').is_file():
            recorded=json.loads((where/'verified.json').read_bytes()).get('original_parent_sha256')
        if recorded is not None:
            require(recorded==sha256(job.original.parent.read_bytes()).hexdigest(),'different physical origin receipt in older control')
        comparisons[name]=dict(user_cycles=stats['user_cycles'],segments=stats['segments'],input_bytes=ref['input_bytes'],
             identical_original_journal_and_normalized_input=True,recorded_parent_sha256=recorded,
             image=ref['image'],journal_bytes=ref['journal_bytes'])
    result=dict(case=case,n=n,external_signed_size=signed,raw_payload_bytes=sum(map(len,job.records)),epochs=len(job.dates),
              parent_image=job.original.trust.raw_image.hex(),original_policy=job.original.trust.policy.hex(),
              parent_bytes=job.original.parent.stat().st_size,parent_sha256=sha256(job.original.parent.read_bytes()).hexdigest(),
              image=source.IMAGE.read_text().strip(),input_bytes=len(job.job),input_sha256=sha256(job.job).hexdigest(),
              journal_bytes=len(received),journal_sha256=sha256(received).hexdigest(),issue_history=job.history.root().hex(),
              cuts=checked,substrate=st,controls=comparisons,rejected=rejections,affinity=sorted(os.sched_getaffinity(0)))
    save(d/'execution.json',result)
    print(case,n,st['user_cycles'],st['segments'],checked[-1]['actual_head'],comparisons,flush=True)


if __name__=='__main__':
    p=ArgumentParser(description=__doc__);p.add_argument('action',choices=('execute','prove'));p.add_argument('case',choices=('go','sabre'))
    p.add_argument('n',type=int);p.add_argument('--threads',type=int,default=10);p.add_argument('--negative',action='store_true')
    a=p.parse_args()
    if a.action=='execute':execute(a.case,a.n,a.threads,a.negative)
    else:prove(a.case,a.n,a.threads,adapter=source)
