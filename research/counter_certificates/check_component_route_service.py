"""Verify cross-date sibling routes against original Go and CT history service proofs."""

import argparse
from collections import Counter
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
from random import Random
from statistics import median
from time import process_time

from bench_split_native_service import opened
from bench_vindex_dated_storage import Original
from check_bounded_native_service import OUT as CONTROLS
from check_causal_native_archive import authority
from check_matched_vindex_pages import CASES, save_report
from check_shared_window_genesis import config
from check_signed_mpt_projection import AREA as SIDE, detached
from check_version_page_service import AREA as PAGES, batches, load
from external_prefix_caps import decode, encode
from native66_shared_opening import prove as stock_prove
from native_bounded_custody import Cache
from native_bounded_proof import ordinary, prove
from native_component_custody import Bank, write
from native_parent_words import xor
from packed_digit_runs import require
from vindex_dated_plan import NativePlan
from vindex_dated_storage import Archive
from vindex_external_audit import mpt_leaf, verify_lookup


OUT = Path('tmp/native-component-routes-2026-11-24')


def all_edges(plan, bank, db):
    total = Counter()
    def primitive(v):
        k, ticket = db._leaf(v)
        total['primitive_evaluations'] += 1
        return mpt_leaf(k, ticket[-1])
    worst = 0
    for a,b in plan.pairs:
        for x, y in ((a,b), (b,a)):
            q = bank.query(db)
            word, mask = q.side(x,y,primitive)
            want_mask = max(x,y) < db.j
            want = xor(plan.hashes[x],plan.hashes[y]) if want_mask else plan.hashes[x]
            require(mask == want_mask and word == want, 'failed cold reconstruction of a true native side')
            worst = max(worst,q.work['fresh_joins'])
            total.update(q.work)
            total['sides'] += 1
    require(worst <= bank.budget, 'unpriced regeneration on some historical point')
    return dict(total, worst=worst)


def timings(calls, methods, repeats):
    expected = {n:[fn(e,ks) for e,ks in calls] for n,fn in methods.items()}
    times = {n:[] for n in methods}
    order = list(methods)
    rng = Random(90312)
    for _ in range(repeats):
        rng.shuffle(order)
        for n in order:
            fn = methods[n]
            begin = process_time()
            result = [fn(e,ks) for e,ks in calls]
            elapsed = process_time()-begin
            require(result == expected[n], 'unstable native proof in matched CPU measurement')
            times[n].append(elapsed)
    return {n:dict(seconds=vals, median_ms_per_call=1000*median(vals)/len(calls)) for n,vals in times.items()}


def run(case, budgets, repeats, covers=None):
    loc,dates,rows,raw,posts,signed_size,pins = load(case)
    plan = NativePlan(loc)
    require(pins == plan.roots, 'different authenticated VIndex history')
    public = {v-1:h for v,h in zip(plan.root_ids,pins,strict=True) if 0 < v <= plan.branch_rows}
    folder = SIDE/(case+'-16')
    output = (OUT/'global-cover' if covers is not None else OUT)/case
    template = decode((folder/'native.packet').read_bytes())
    require(template[0] == dates[-1] and template[1] == raw.at(dates[-1]).root and template[3] == pins[-1],
            'different authorized packet')
    issued = sorted({r[0] for r in template[5]+template[6]})
    queries = batches(dates,posts,9217)
    native_calls = [(0,[b'empty']), *queries, (len(dates),issued)]
    timed = [queries[(len(queries)-1)*i//63] for i in range(64)]
    _,_,operator,offline = authority(case,dates)
    origin = 'go' if case in ('go','go49152') else case
    note = config('go' if origin == 'go' else 'sabre')[-1].resolve()
    raw_dir = PAGES/'go-4096-1024-256/original-source' if case == 'go' else loc.parent
    raw_bytes = sum((raw_dir/f).stat().st_size for f in ('raw.frames','raw.offsets','raw.perfect'))
    results = {}
    with ExitStack() as st:
        db = opened(st,Archive(folder,loc,'rank-local',leaf_hashes=False,mapped=True,meter=False))
        old = opened(st,Original(loc,True))
        require(db.map.tables['digests'][1] == 0, 'free native proper words in base storage')
        shared = raw_bytes+sum(f.size for f in (db.meta,db.map,*db.store.values()))
        originals = [stock_prove(old,e,ks)[0] for e,ks in native_calls]
        for t in budgets:
            begin = process_time()
            path = output/f'bank-{t}'
            anchors = None if covers is None else json.loads((covers/f'{case}-{t}.json').read_bytes())['anchors']
            costs = write(plan,path,t,anchors=anchors)
            costs['build_cpu_seconds'] = process_time()-begin
            require(costs['bytes'] == path.stat().st_size, 'physical archive size differs')
            bank = opened(st,Bank(path,plan.identity,public))
            edge = all_edges(plan,bank,db)
            require(edge['worst'] == costs['worst'], 'inexact cold one-key worst case')
            total = Counter()
            fingerprint = sha256()
            for (e,ks), gold in zip(native_calls, originals, strict=True):
                reader = bank.query(db)
                packet, sender = prove(db,e,ks,side=reader.side)
                regular,view,receiver = ordinary(pins[e],ks,packet)
                require(regular == gold and reader.work['fresh_joins'] <= t*reader.work['absolute_frontiers']
                        and reader.work['absolute_frontiers'] <= len(ks), 'incorrect native point or batch route')
                for k in ks:
                    val, side = view.lookup(k,wire=True)
                    verify_lookup(pins[e],k,val,side)
                    total['positive' if val is not None else 'absent'] += 1
                fingerprint.update(regular)
                total.update(reader.work)
                total.update(sender)
                total.update(wire_bytes=len(packet), stock_wire_bytes=len(regular), checks=receiver['native_forks'])
            signed = list(template)
            signed[4] = regular
            checked = detached(encode(signed),issued,origin,note,operator.resolve(),offline.resolve())
            methods = {'old66':lambda e,ks:stock_prove(old,e,ks)[0],
                       'component':lambda e,ks:prove(db,e,ks,side=bank.query(db).side)[0]}
            other_sizes = {}
            for mode in ('literal','mixed'):
                control = CONTROLS/case/f'{t}-{mode}'
                if control.exists():
                    cached = opened(st,Cache(control,plan.identity))
                    methods[mode] = lambda e,ks,c=cached:prove(db,e,ks,c)[0]
                    other_sizes[mode] = control.stat().st_size
            times = timings(timed,methods,repeats)
            results[t] = dict(costs=costs, all_edges=edge, transactions=len(native_calls), requests=dict(total),
                              sha256=fingerprint.hexdigest(), stock=checked, complete_bytes=shared+costs['bytes'],
                              common_bytes=shared, matched_side_file_bytes=other_sizes, warm_sender_cpu=times)
            save_report(output/f'checked-{t}.json',results[t])
            print(case,t,costs['bytes'],edge['worst'],len(native_calls),other_sizes,flush=True)
    save_report(output/'summary.json',dict(case=case,raw_rows=len(rows),epochs=len(dates),signed_size=signed_size,
                matched_transactions=len(timed),pinned_to=sorted(os.sched_getaffinity(0)),results=results))


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('case',choices=CASES)
    p.add_argument('--budgets',nargs='+',type=int,default=[1,4])
    p.add_argument('--core',type=int,default=min(os.sched_getaffinity(0)))
    p.add_argument('--repeats',type=int,default=5)
    p.add_argument('--covers',type=Path)
    args = p.parse_args()
    os.sched_setaffinity(0,{args.core})
    run(args.case,args.budgets,args.repeats,args.covers)
