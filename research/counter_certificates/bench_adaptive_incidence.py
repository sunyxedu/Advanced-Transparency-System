"""Compare selective one-way promotions at the same authenticated dates and raw historical windows."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from time import process_time

import adaptive_incidence as hybrid
from bench_incidence_directory import OUT,queries,source_batches
from check_carry_splice_source import compress
from check_catalog_splice_source import OUT as ORIGINAL,collect
from check_matched_vindex_pages import save_report
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode
from packed_digit_runs import require
from vindex_external_audit import SourceValues


def build(ratio,frames,oracle):
    owner,pin = hybrid.Publisher(ratio),hybrid.GENESIS
    snaps,proofs,stages = [],[],[]
    for src,other in zip(frames,oracle,strict=True):
        before = process_time()
        snap,wire,cost = owner.append(src)
        pub = process_time()-before
        before = process_time()
        pin,_,_,_ = hybrid.epoch(pin,other,ratio,wire=wire)
        verify = process_time()-before
        require(pin == snap.pin,'cold selective promotion changed the old-root result')
        snaps.append(snap);proofs.append(wire)
        stages.append(dict(native_bytes=len(wire),compressed_witness=len(compress(wire)[0]),publisher_cpu=pub,audit_cpu=verify,**cost))
    return owner,snaps,proofs,stages


def run(case,ratios,disk):
    folder = OUT/case
    rows,raw,dates,labels,licensed,_,_ = collect(case)
    frames,oracle = source_batches(rows,labels,dates),source_batches(rows,licensed,dates)
    values = SourceValues(ORIGINAL/case,existing=True)
    try:
        asks = list(queries(rows,raw,dates,licensed,values))
    finally:
        values.close()
    native = json.loads((folder/'report.json').read_bytes())
    for ratio in ratios:
        name = f'adaptive-{ratio}'
        owner,snaps,proofs,stages = build(ratio,frames,oracle)
        (folder/(name+'.pins')).write_bytes(encode([s.pin.fields() for s in snaps]))
        (folder/(name+'.proofs')).write_bytes(encode(proofs))
        result = dict(ratio=ratio,steps=stages)
        totals = Counter()
        for s in stages:
            totals.update(s)
        result['totals'] = dict(totals)
        charges,answers = Counter(),[]
        for e,t,k,lo,hi,last,hits,bodies,sides in asks:
            snap = snaps[e]
            versions,ps = hybrid.serve(owner,snap,t,k,lo,hi,latest=last)
            require(ps == hits,'different original output under mixed ownership')
            rates = []
            for tag,w in versions:
                answer = hybrid.read(snap.pin,t,k,lo,hi,w,bodies,latest=last)
                require(answer == list(zip(ps,bodies)),'bad authenticated historical body or absence')
                rates.append((len(compress([w,bodies,sides])[0]),tag,len(w)))
            actual,variant,proof_size = min(rates)
            charges.update(queries=1,returned=len(ps),held_complete_bytes=actual,index_bytes=proof_size,**{'selected_'+variant:1})
            answers.append([len(ps),sha256(encode([ps,tuple(TreeHash.leaf(b) for b in bodies)])).digest()])
        require(sha256(encode(answers)).hexdigest() == native['arms']['frequency']['windows']['answers'],
                'wrong genuine source response cohort')
        result['held_windows'] = dict(charges)
        result['migrated_keys'] = len(owner.where)
        result['resident_keys'] = len(owner.resident)
        if disk:
            from adaptive_incidence_storage import price
            result['archive'] = price(case,owner,snaps,asks,folder/(name+'.rows'))
        save_report(folder/(name+'.json'),result)
        print(case,name,totals.get('first_promotions',0),totals['compressed_witness'],charges['held_complete_bytes'],flush=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('cases',nargs='+')
    cli.add_argument('--ratios',type=int,nargs='+',default=[1,2,4])
    cli.add_argument('--archive',action='store_true')
    a=cli.parse_args()
    for c in a.cases:
        run(c,a.ratios,a.archive)
