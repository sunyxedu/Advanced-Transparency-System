"""Seal and verify the identical Sabre 16 journal under matched, fixed CPU allocations."""

import argparse
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from statistics import median
from tempfile import mkdtemp

from carry_cut_splice_input import input_for
from check_matched_vindex_pages import save_report
from check_ordered_catalog_cut_source import AREA as CUT, IMAGE as CID, PROGRAM as CP, stock
from check_ordered_catalog_source import AREA as FULL, HOST, ID as FID, PROGRAM as FP
from ct_semantic_index import verified_journal
from packed_digit_runs import require


def recorded(where):
    observation = json.loads((where/'prove-observations.jsonl').read_text().splitlines()[-1])
    ps = [p for p in observation['processes'].values() if p['name'] == 'r0vm']
    peak,user,sys,wall = map(float,(where/'prove.resources').read_text().splitlines()[-1].split())
    metrics = {a:int(b) for a,b in re.findall(r'(user_cycles|total_cycles|segments|receipt_bytes)=(\d+)',
                                              (where/'prove.log').read_text())}
    require(ps and len(metrics) == 4,'incomplete earlier measurement for this receipt')
    return dict(status=0,max_process_rss_kib=int(peak),cpu_s=user+sys,wall_s=wall,
                r0vm_peak_hwm_kib=max(p['max_rss_kib'] for p in ps),r0vm_sampled_cpu_s=sum(p['cpu_s'] for p in ps),
                sampled_tree_peak_rss_kib=observation['peak_sum_rss_kib'],sample_interval_s=.5,**metrics)


def trial(where,program,image,witness,source,threads):
    receipt,pending = where/'receipt',where/'receipt.pending'
    kept = receipt if receipt.exists() else pending
    if kept.exists():
        try:
            require(verified_journal(HOST,image,kept) == source.journal,'incomplete previous proof')
            cost = recorded(where)
        except (ValueError,OSError,IndexError,KeyError):
            stale = Path(mkdtemp(dir=where,prefix='incomplete-'))
            for f in (kept,where/'prove.log',where/'prove.resources',where/'prove-observations.jsonl'):
                if f.exists():
                    f.replace(stale/f.name)
        else:
            if kept == pending:
                pending.replace(receipt)
            return cost
    cost = stock(['prove',program,witness,pending,'succinct',source.parent],where,'prove',threads)
    require(verified_journal(HOST,image,pending) == source.journal,'certificate did not verify')
    pending.replace(receipt)
    return cost


def bench(out,cores):
    require(cores and set(cores) <= os.sched_getaffinity(0),'unavailable benchmark core')
    os.sched_setaffinity(0,set(cores))
    out.mkdir(parents=True,exist_ok=True)
    source = input_for('sabre',16)
    programs = {'full':(FP,FID,FULL/'sabre16'/'input'),'cuts':(CP,CID,CUT/'sabre16'/'input')}
    paired = {k:[] for k in programs}
    with (out/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        for r,order in enumerate((('full','cuts'),('cuts','full'))):
            for mode in order:
                program,idfile,witness = programs[mode]
                image = idfile.read_text().strip()
                where = out/f'{r}-{mode}'
                where.mkdir(exist_ok=True)
                receipt = where/'receipt'
                report = where/'resources.json'
                if report.exists():
                    stats = json.loads(report.read_bytes())
                    require(stats['cores'] == sorted(cores) and stats['image'] == image and
                            stats['parent'] == sha256(source.parent.read_bytes()).hexdigest() and
                            stats['input'] == sha256(witness.read_bytes()).hexdigest(), 'different benchmark enrollment')
                else:
                    cost = trial(where,program,image,witness,source,len(cores))
                    stats = dict(**cost,cores=sorted(cores),image=image,parent=sha256(source.parent.read_bytes()).hexdigest(),
                                 input=sha256(witness.read_bytes()).hexdigest(),digest=sha256(receipt.read_bytes()).hexdigest())
                    save_report(report,stats)
                require(verified_journal(HOST,image,receipt) == source.journal
                        and sha256(receipt.read_bytes()).hexdigest() == stats['digest'], 'different measured receipt')
                paired[mode].append(stats)
                print(r,mode,stats['wall_s'],stats['cpu_s'],stats['receipt_bytes'],flush=True)
    summary = {k:{f:median(x[f] for x in trials) for f in ('wall_s','cpu_s','r0vm_peak_hwm_kib','receipt_bytes')}
               for k,trials in paired.items()}
    save_report(out/'comparison.json',dict(cores=sorted(cores),order=['full','cuts','cuts','full'],
                raw_rows=16,registered_occurrences=22,journal=sha256(source.journal).hexdigest(),
                parent=sha256(source.parent.read_bytes()).hexdigest(),trial_medians=summary,samples=paired))


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('--cores',type=int,nargs='+',default=[40,41,42,43])
    cli.add_argument('--out',type=Path,default=Path('tmp/ordered-catalog-splice-2026-11-25/paired-sabre16'))
    args = cli.parse_args()
    bench(args.out,args.cores)
