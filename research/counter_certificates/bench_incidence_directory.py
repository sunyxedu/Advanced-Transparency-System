"""Compare cumulative hashed slot schedules on the same source-authorized publications and original answers."""

import argparse
from bisect import bisect_left
from collections import Counter,defaultdict
from hashlib import sha256
import json
from math import log2
from pathlib import Path
from time import process_time
from types import SimpleNamespace

from check_carry_splice_source import compress
from check_catalog_splice_source import OUT as FLAT,collect
from check_matched_vindex_pages import save_report
from check_signed_native_hard import raw_sides
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode,decode
from incidence_directory import GENESIS,Publisher,check_update
from incidence_query import read,serve
from packed_digit_runs import require
from vindex_external_audit import SourceValues
from vindex_history import verify_raw_records


OUT = Path('tmp/incidence-directory-2026-11-25')
CAP = Path('tmp/local-one-height-2026-11-25')


def source_batches(rows,groups,dates):
    start = 0
    frames = []
    for end in dates:
        touched = defaultdict(list)
        for p in range(start,end):
            h = TreeHash.leaf(rows[p])
            for k in sorted(set(groups[p])):
                touched[k].append((p,h))
        frames.append(sorted(touched.items()))
        start = end
    require(start == len(rows),'calendar did not reach the original raw data')
    return frames


def information(frames):
    g = Counter(k for groups in frames for k,_ in groups)
    k = [len(v) for v in frames]
    total = sum(k)
    if not total:
        return dict(incidences=0,epoch_key_information=0,keys=0,epochs=len(k))
    h = sum(n*log2(total/n) for n in g.values())/total
    conditional = sum(n*log2(n) for n in k if n)/total
    return dict(incidences=total,epoch_key_information=h-conditional,edge_key_entropy=h,
                mean_log_batch=conditional,keys=len(g),epochs=len(k))


def build(frames,mode,oracle=None):
    owner,pin = Publisher(mode),GENESIS
    snapshots,proofs,stages = [],[],[]
    for e,src in enumerate(frames):
        clock = process_time()
        snap,wire,work = owner.append(src)
        publisher_cpu = process_time()-clock
        clock = process_time()
        pin,checked = check_update(pin,(oracle[e] if oracle is not None else src),mode,wire,claimed=snap.pin)
        audit_cpu = process_time()-clock
        require(checked == work,'detached audit changed the layout work')
        snapshots.append(snap)
        proofs.append(wire)
        stages.append(dict(issued=snap.pin.seal(mode).hex(),witness_bytes=len(wire),compressed_witness=len(compress(wire)[0]),
                           publisher_cpu=publisher_cpu,audit_cpu=audit_cpu,**work))
    return owner,snapshots,proofs,stages


def queries(rows,raw,dates,labels,source):
    positions = defaultdict(list)
    for p,group in enumerate(labels):
        for k in sorted(set(group)):
            positions[k].append(p)
    counts = Counter({k:len(v) for k,v in positions.items()})
    keys = list(dict.fromkeys((counts.most_common(1)[0][0],min(counts,key=lambda k:(counts[k],k)),
                               min(counts,key=lambda k:(abs(counts[k]-3),k)),b'!!ats-splice-absent!!')))
    for e in sorted({(len(dates)-1)*i//9 for i in range(10)}):
        t = dates[e]
        for k in keys:
            for lo,hi,last in ((0,t,False),(t//2,t,False),(0,t,True),(t//3,t//3,False)):
                ps = positions.get(k,[])
                hits = ps[bisect_left(ps,lo):bisect_left(ps,hi)]
                if last:
                    hits = hits[-1:]
                bodies = [rows[p] for p in hits]
                root = raw.at(t).root
                sides = raw_sides(SimpleNamespace(n=t,root=root,subroot=source.subroot),hits,dict(zip(hits,bodies))) if hits else b''
                if hits:
                    verify_raw_records(t,root,tuple(hits),tuple(bodies),tuple(sides[i:i+32] for i in range(0,len(sides),32)))
                yield e,t,k,lo,hi,last,hits,bodies,sides


def query_cost(owner,snaps,asks):
    gold,totals,cohorts = [],Counter(),defaultdict(Counter)
    for e,t,k,lo,hi,last,hits,bodies,sides in asks:
        snap = snaps[e]
        wire,ps = serve(owner,snap,t,k,lo,hi,latest=last)
        answer = read(snap.pin,owner.mode,t,k,lo,hi,wire,bodies,latest=last)
        require(ps == hits and answer == list(zip(hits,bodies)),'different genuine keyed old answer')
        gold.append([len(ps),sha256(encode([ps,tuple(TreeHash.leaf(v) for v in bodies)])).digest()])
        full = len(compress([wire,bodies,sides])[0])
        counts = dict(queries=1,outputs=len(hits),held_complete_bytes=full,index_only_bytes=len(wire),
                      with_no_separate_raw_frontier=len(compress([wire,bodies])[0]))
        totals.update(counts)
        kind = 'empty-range' if lo == hi else 'absent' if k.startswith(b'!!') else 'latest' if last else 'full' if lo==0 else 'suffix'
        cohorts[kind].update(counts)
    return dict(total=dict(totals),cohorts={k:dict(v) for k,v in cohorts.items()},answers=sha256(encode(gold)).hexdigest())


def run(case,physical=False):
    rows,raw,dates,labels,licensed,policy,source = collect(case)
    frames = source_batches(rows,labels,dates)
    oracle = source_batches(rows,licensed,dates)
    rawstore = SourceValues(FLAT/case,existing=True)
    try:
        asks = list(queries(rows,raw,dates,licensed,rawstore))
    finally:
        rawstore.close()
    folder = OUT/case
    folder.mkdir(parents=True,exist_ok=True)
    original = json.loads((CAP/case/'matched-held.json').read_bytes())
    report = dict(case=case,original_raw=len(rows),external_authority=source,mapper=policy.hex(),
                  distribution=information(frames),prior_cap=original['arms']['local-cap1'],arms={})
    for mode in ('fixed','frequency'):
        owner,snaps,proofs,stages = build(frames,mode,oracle)
        q = query_cost(owner,snaps,asks)
        require(q['answers'] == original['answers'],'query cohort differs from previously verified old roots')
        (folder/(mode+'.proofs')).write_bytes(encode(proofs))
        (folder/(mode+'.pins')).write_bytes(encode([s.pin.fields() for s in snaps]))
        totals = Counter()
        for s in stages:
            totals.update({k:v for k,v in s.items() if k != 'issued'})
        arm = dict(windows=q,stages=stages,totals=dict(totals),
                   locator_epochs=sum(map(len,owner.moves.values())))
        if physical:
            from incidence_storage import price
            arm['archive'] = price(case,owner,snaps,asks,folder/(mode+'.rows'))
        report['arms'][mode] = arm
    save_report(folder/'report.json',report)
    print(case,report['distribution'],[(k,v['totals']['compressed_witness'],v['windows']['total']['held_complete_bytes'])
                                      for k,v in report['arms'].items()],flush=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('--archive',action='store_true')
    cli.add_argument('cases',nargs='+',choices=['go144','sabre464','go49152','sabre','argon','go'])
    args = cli.parse_args()
    for case in args.cases:
        run(case,args.archive)
