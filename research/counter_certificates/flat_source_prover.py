"""Checkpoint native segment proofs for one flat projection with two future or already resolved original issuers."""

import argparse
import fcntl
import json
import os
from pathlib import Path
import subprocess
import time

from check_online_slot_dictionary import infrastructure
from ct_semantic_index import verified_journal
from packed_digit_runs import require
from rank_page_cover import split_size


def layout(case,end,base,root):
    home=base/(case if end==128 else case+str(end))
    if end==128:
        graph=root/'horizon-projection-2026-11-21'/(case+'128')
        expected=[home/'ordinary.expected',home/'grouped.expected']
        receipts=[graph/'final-control/ordinary.receipt',graph/'group-joint'/('0-'+str(4 if case=='sabre' else 3)+'.receipt')]
    else:
        native=root/'large-original-source-2026-11-22'/case/str(end)/'indexes'
        expected=[native/'ordinary.expected',native/'grouped.expected']
        receipts=[native/'ordinary.receipt',native/'grouped.receipt']
    ids=[infrastructure(case,k,root)[2] for k in ('ordinary','grouped')]
    host=infrastructure(case,'ordinary',root)[3]
    if end==128:
        for image,journal,source in zip(ids,expected,receipts,strict=True):
            true=verified_journal(host,image,source)
            if journal.is_file():
                require(journal.read_bytes()==true,'different previous original issuer')
            else:
                journal.write_bytes(true)
    return home,ids,expected,receipts,host


def ranges(start,count):
    if count>1:
        cut=split_size(count)
        yield from ranges(start,cut)
        yield from ranges(start+cut,count-cut)
        yield start,count


def piece(home,start,count):
    return home/(f'{start:05}.lifted' if count==1 else f'range-{start:05}-{count:05}.proof')


def pool(binary,where,threads,offset,*,joins):
    count=len(list(where.glob('*.segment')))
    require(count>0 and (where/'layout.plan').is_file(),'capture the conditional execution first')
    assignments=list(ranges(0,count)) if joins else [(i,1) for i in range(count)]
    offset%=len(assignments) if assignments else 1
    assignments=assignments[offset:]+assignments[:offset]
    env=os.environ.copy()
    env.pop('RISC0_DEV_MODE',None)
    env['RAYON_NUM_THREADS']=str(threads)
    while any(not piece(where,i,n).is_file() for i,n in assignments):
        worked=False
        for i,n in assignments:
            output=piece(where,i,n)
            if output.is_file():
                continue
            if joins:
                mid=split_size(n)
                if not piece(where,i,mid).is_file() or not piece(where,i+mid,n-mid).is_file():
                    continue
            lockfile=where/(f'range-{i:05}-{n:05}.lock' if joins else f'{i:05}.lock')
            with lockfile.open('a') as lock:
                try:
                    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                except BlockingIOError:
                    continue
                if output.is_file():
                    continue
                cmd=([binary,'range',where,str(i),str(n)] if joins else [binary,'worker',where,str(i)])
                print(json.dumps(dict(start=i,count=n,working=True)),flush=True)
                subprocess.run(cmd,check=True,env=env)
                worked=True
        if not worked:
            time.sleep(5)


def run(args):
    root=args.root
    base=args.flat
    home,ids,expected,receipts,host=layout(args.case,args.end,base,root)
    where=home/'conditional'
    phase=home/'pending-flat.proof'
    image=(base/'approved/flat_sorted_source.id').read_text().strip()
    binary=root/'large-original-source-2026-11-22/target/release/conditional_flat_source'
    env=os.environ.copy()
    env.pop('RISC0_DEV_MODE',None)
    env['RAYON_NUM_THREADS']=str(args.threads)
    cmd=None
    if args.action=='capture':
        cmd=[binary,'capture',base/'approved/flat_sorted_source.bin',home/'input',home/'expected',
             ids[0],expected[0],ids[1],expected[1],where]
    elif args.action in ('worker','ranges'):
        return pool(binary,where,args.threads,args.offset,joins=args.action=='ranges')
    elif args.action=='join':
        cmd=[binary,'join',where,phase]
    else:
        if args.end>128:
            from original_extension_indexes import build_case
            from snapshot_hash_archive import Archive
            from flat_sorted_source import Material
            source=build_case(args.case,args.end,verified=True,root=root,folder=root/'large-original-source-2026-11-22')
            priors=[(bytes.fromhex(i),verified_journal(host,i,p)) for i,p in zip(ids,receipts,strict=True)]
            actual,wanted=Material(source,Archive()).job(priors)
            require(actual==(home/'input').read_bytes() and wanted==(home/'expected').read_bytes(),
                    'conditional native inputs differ from the fully authenticated source')
        cmd=[binary,'resolve',where,image,home/'expected',phase,ids[0],expected[0],receipts[0],
             ids[1],expected[1],receipts[1],home/'receipt']
    subprocess.run(cmd,check=True,env=env)
    if args.action=='resolve':
        require(verified_journal(host,image,home/'receipt')==(home/'expected').read_bytes(),
                'stock verifier rejected the final resolved flat claim')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('capture','worker','ranges','join','resolve'))
    p.add_argument('case',choices=('go','sabre'))
    p.add_argument('end',type=int)
    p.add_argument('--root',type=Path,default=Path('tmp'))
    p.add_argument('--flat',type=Path,default=Path('tmp/flat-sorted-source-2026-11-22'))
    p.add_argument('--threads',type=int,default=8)
    p.add_argument('--offset',type=int,default=0)
    a=p.parse_args()
    require(a.threads>0,'positive native worker thread count required')
    run(a)
