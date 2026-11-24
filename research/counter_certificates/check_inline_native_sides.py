"""Compare one- and two-digest parent pages with direct original-child reads at the same real old roots."""

import json
import os
from pathlib import Path
from random import Random
from statistics import median
from subprocess import run
import sys
from tempfile import TemporaryDirectory
from time import process_time

from check_causal_native_archive import authority
from check_shared_window_genesis import config
from check_version_page_service import load,batches
from external_prefix_caps import decode,encode
from inline_native_sides import KINDS,PIN,ProofRows,make
from native_mpt_projection import verify
from native_version_pages import Versions
from packed_digit_runs import require
from vindex_external_audit import ExternalAudit


OUT=Path('tmp/inline-native-parent-pages-2026-11-24')
SPLIT=Path('tmp/split-native-issued-2026-11-24')


def assay(case):
    where=OUT/case
    where.mkdir(parents=True,exist_ok=True)
    loc,dates,_,_,posts,_,pins=load(case)
    h=Versions(loc)
    train=batches(dates,posts,889)
    test=batches(dates,posts,9217)
    price=h.workload(train)
    direct=ExternalAudit(loc,existing=True)
    try:
        gold=[[direct.lookup(e,k)[:2] for k in ks] for e,ks in test]
    finally:
        direct.close()
    results={}
    readers={}
    parts={}
    timings={k:[] for k in KINDS}
    verify_times={k:[] for k in KINDS}
    costs={}
    for k,(_,bf,bl) in KINDS.items():
        fields=bf,bl,k=='lean_pair'
        if fields not in parts:
            # The connected-tree solver uses two positive site weights and a fixed cap.
            diff=(bf-bl)//2
            if k=='lean_pair':
                weights=[bf if any(h.tree.children[v] for v in children) else bl for children in h.tree.children]
                parts[fields],_=h.tree.partition(price,1024,site_weights=weights,entry=0)
            else:
                parts[fields],_=h.tree.partition(price,1024+diff,row=(bf+bl)//2,digest=diff,entry=0)
        disk=make(h,parts[fields],4096,where/k,k)
        readers[k]=ProofRows(where/k,loc,k)
        results[k]=dict(archive=disk)
    try:
        native_words=[]
        for k in ('proper','pair','both','all','lean_pair'):
            rd=readers[k]
            for i,((e,ks),expected) in enumerate(zip(test,gold,strict=True)):
                root,wire=rd.batch_wire(e,ks)
                require(pins[e]==root,'native old release changed')
                opened,counts=verify(root,ks,wire)
                require([opened.lookup(name,wire=True) for name in ks]==expected,'different ordinary native points')
                row=(len(wire),counts['native_leaves'],counts['native_forks'])
                if k=='proper':
                    native_words.append(row)
                else:
                    require(row==native_words[i],'different native verification work or packet length')
            results[k]['reads']=dict(rd.stats)
        rng=Random(291)
        for _ in range(5):
            order=list(readers)
            rng.shuffle(order)
            for k in order:
                producer=verifier=0
                rd=readers[k]
                for (e,ks) in test:
                    start=process_time()
                    root,wire=rd.batch_wire(e,ks)
                    middle=process_time()
                    verify(root,ks,wire)
                    end=process_time()
                    producer+=middle-start
                    verifier+=end-middle
                timings[k].append(producer)
                verify_times[k].append(verifier)
        _,_,pub,stock=authority(case,dates)
        origin='go' if case in ('go','go49152') else case
        note=config('go' if origin=='go' else 'sabre')[-1].resolve()
        for family,base in [('ordinary_sparse','band-8'),('one_opaque','all_native')]:
            original=SPLIT/case
            # Only the common signed source, windows and historical request are reused.
            sample=decode((original/(base+'.packet')).read_bytes())
            asks=decode((original/(base+'.request')).read_bytes())
            for k in ('proper','pair','both','lean_pair'):
                root,wire=readers[k].batch_wire(len(dates),asks)
                require(sample[3]==root,'different held native target')
                envelope=list(sample)
                envelope[4]=wire
                with TemporaryDirectory() as d:
                    p=Path(d)
                    (p/'packet').write_bytes(encode(envelope))
                    (p/'request').write_bytes(encode(asks))
                    check=Path(__file__).with_name('check_signed_mpt_projection.py').resolve()
                    result=run([sys.executable,check,'detached',origin,note,pub.resolve(),stock.resolve()],
                               cwd=p,capture_output=True,check=True)
                    costs[k,family]=dict(json.loads(result.stdout),bytes=(p/'packet').stat().st_size)
    finally:
        for rd in readers.values():
            rd.close()
    for k,row in results.items():
        row.update(producer_cpu_median=median(timings[k]),client_cpu_median=median(verify_times[k]),
                   producer_cpu=timings[k],client_cpu=verify_times[k],
                   cold={f:v for (label,f),v in costs.items() if label==k})
    reference=json.loads((Path('tmp/native-history-page-layout-2026-11-24')/f'{case}-4096-1024-256'/'report.json').read_bytes())
    shared=reference['shared_files']
    for row in results.values():
        row['with_common_raw_and_postings']=sum(shared.values())+row['archive']['bytes']+row['archive']['root_index']
    report=dict(case=case,indexed=dates[-1],issued=len(dates),training=len(train),heldout=len(test),
                names=sum(len(ks) for _,ks in test),stored_original_roots=len(h.roots)*PIN.size,shared=shared,
                installed_cpu=sorted(os.sched_getaffinity(0)),methods=results,
                measurement='Independent 4 KiB application block cache for each heldout transaction, warm OS; five interleaved CPU trials. Point program, digest count/width, genuine raw and signed scope are matched. Whole file comparison charges identical accompanying raw/position files; same public trust and registration receipts additional.')
    (where/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    print(case,{k:(v['archive']['bytes'],v['reads']['aligned_page_blocks'],round(v['producer_cpu_median'],3)) for k,v in results.items()},flush=True)


if __name__=='__main__':
    if len(sys.argv)>2:
        os.sched_setaffinity(0,{int(sys.argv[2])})
    assay(sys.argv[1])
