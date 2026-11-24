"""Bound, serialize and independently serve all original dates with a nonlayer native cache."""

import argparse
from collections import Counter
from contextlib import ExitStack
from hashlib import sha256
import os
from pathlib import Path
from time import process_time

from bench_split_native_service import opened
from bench_vindex_dated_storage import Original
from check_causal_native_archive import authority
from check_matched_vindex_pages import CASES, save_report
from check_shared_window_genesis import config
from check_signed_mpt_projection import AREA as SIDE, detached
from check_version_page_service import AREA as PAGES, batches, load
from external_prefix_caps import decode, encode
from native66_shared_opening import prove as original_prove
from native_bounded_cache import bounds
from native_bounded_custody import Cache, write
from native_bounded_proof import ordinary, prove
from native_literal_date_certificate import certify
from packed_digit_runs import require
from vindex_dated_plan import NativePlan
from vindex_dated_storage import Archive
from vindex_external_audit import verify_lookup


OUT = Path('tmp/bounded-native-parent-2026-11-24')


def worst_case(db, plan, root, ops, r, q):
    v = root
    while 0 <= v < db.j:
        a,b = plan.pairs[v]
        x,y = min(a,db.j),min(b,db.j)
        edge = ops[v]&2
        left = q[x]+(0 if edge else r[y])
        right = q[y]+(0 if edge else r[x])
        v = a if left >= right else b
    return db._leaf(v)[0] if v >= 0 else b'!!empty!!'


def run(case, budgets, core):
    os.sched_setaffinity(0, {core})
    loc,dates,rows,raw,posts,signed_size,pins = load(case)
    plan = NativePlan(loc)
    require(plan.roots == pins, 'different authorized original map')
    folder = SIDE/(case+'-16')
    output = OUT/case
    template = decode((folder/'native.packet').read_bytes())
    issued = sorted({v[0] for v in template[5]+template[6]})
    require(template[0] == dates[-1] and template[1] == raw.at(dates[-1]).root and template[3] == pins[-1],
            'unrelated original signed response')
    source = PAGES/'go-4096-1024-256/original-source' if case == 'go' else loc.parent
    raw_bytes = sum((source/n).stat().st_size for n in ('raw.frames','raw.offsets','raw.perfect'))
    pool = batches(dates,posts,9217)
    qs = [pool[(len(pool)-1)*k//31] for k in range(32)]
    qs.append((len(dates),issued))
    root_ids = [i-1 for i in plan.root_ids]
    _,_,operator,offline = authority(case,dates)
    origin = 'go' if case in ('go','go49152') else case
    note = config('go' if origin == 'go' else 'sabre')[-1].resolve()
    summary = {}
    with ExitStack() as st:
        db = opened(st,Archive(folder,loc,'rank-local',leaf_hashes=False,mapped=True,meter=False))
        old = opened(st,Original(loc,True))
        shared = raw_bytes+sum(f.size for f in (db.meta,db.map,*db.store.values()))
        require(db.map.tables['digests'][1] == 0, 'unpriced proper hashes in navigation')
        for t in budgets:
            certificate = certify(plan,t)
            save_report(output/f'{t}-lower.json',certificate)
            for is_mixed in (False,True):
                arm = f'{t}-'+('mixed' if is_mixed else 'literal')
                before = process_time()
                metrics = write(plan,output/arm,t,is_mixed)
                metrics['publisher_planner_cpu'] = process_time()-before
                cache = opened(st,Cache(output/arm,plan.identity))
                ops = bytearray(cache.policy(i) for i in range(plan.branch_rows))
                used = bytes(ops)
                r,q = bounds(plan.pairs,ops)
                require(bytes(ops) == used, 'archive points at the wrong regeneration child')
                seen = 0
                for e,root in enumerate(root_ids):
                    k = worst_case(db,plan,root,ops,r,q)
                    w,work = prove(db,e,[k],cache)
                    regular,view,_ = ordinary(pins[e],[k],w)
                    target = q[root] if 0 <= root < db.j else 0
                    require(work['fresh_joins'] == target == metrics['root_worst'][e] <= t,
                            'concrete worst-case point exceeds or fails to attain its exact bound')
                    expected = old.lookup(e,k)[:2]
                    require(view.lookup(k,wire=True) == expected and regular == original_prove(old,e,[k])[0],
                            'wrong historical worst-case native point')
                    seen += 1
                total = Counter()
                proof_hash = sha256()
                for e,ks in qs:
                    packet, work = prove(db,e,ks,cache)
                    direct, view, checked = ordinary(pins[e],ks,packet)
                    require(work['fresh_joins'] <= t*len(ks) and direct == original_prove(old,e,ks)[0],
                            'mixed frontier exceeds batch cap or changes original multiproof')
                    for k in ks:
                        v,point = view.lookup(k,wire=True)
                        verify_lookup(pins[e],k,v,point)
                        require((v,point) == old.lookup(e,k)[:2], 'incorrect ordinary old response')
                        total['positive' if v is not None else 'absent'] += 1
                    proof_hash.update(direct)
                    total.update(work)
                    total.update(transactions=1,wire_bytes=len(packet),ordinary_bytes=len(direct),
                                 receiver_forks=checked['native_forks'],receiver_xors=checked['xor_operands'])
                wrapped = [*template]
                wrapped[4] = direct
                stock = detached(encode(wrapped),issued,origin,note,operator.resolve(),offline.resolve())
                metrics.update(old_dates_including_genesis=seen, received=dict(total), ordinary_proofs_sha256=proof_hash.hexdigest(),
                               original_issuer=stock, full_files=shared+metrics['bytes'], shared_files=shared)
                save_report(output/(arm+'.json'),metrics)
                summary[arm] = dict(bytes=metrics['bytes'],words=metrics['words'],full=metrics['full_files'],
                                    max=metrics['largest_single'],latest_optimum=metrics['individually_optimal_words'][-1],
                                    receiver_xors=total['receiver_xors'],wire=total['wire_bytes'],extra_sha=total['fresh_joins'],
                                    validated=seen, planner_cpu=metrics['publisher_planner_cpu'],
                                    historical_literal_lower=certificate['lower'])
                print(case,arm,summary[arm],flush=True)
    save_report(output/'verified.json',dict(case=case, raw_rows=len(rows), epochs=len(dates), signed_size=signed_size,
                common_request_sha256=sha256(encode(qs)).hexdigest(), results=summary))


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('case',choices=CASES)
    cli.add_argument('--core',type=int,default=min(os.sched_getaffinity(0)))
    cli.add_argument('--budgets',type=int,nargs='+',default=[1,4])
    opt = cli.parse_args()
    run(opt.case,opt.budgets,opt.core)
