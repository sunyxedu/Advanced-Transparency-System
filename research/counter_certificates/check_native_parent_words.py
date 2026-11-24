"""Audit every original parent edge and time actual old multiproofs on the four signed corpora."""

import argparse
from collections import Counter
from contextlib import ExitStack
from hashlib import sha256
from itertools import combinations, product
from math import ceil
import os
from pathlib import Path
from random import Random
from statistics import median

from bench_split_native_service import measure, opened
from bench_vindex_dated_storage import Original as OldFiles
from check_causal_native_archive import authority
from check_matched_vindex_pages import CASES, save_report
from check_shared_window_genesis import config
from check_signed_mpt_projection import AREA as SIDE, detached
from check_split_native_release import AREA as SPLIT
from check_version_page_service import AREA as PAGES, batches, load
from external_prefix_caps import decode, encode
from native66_shared_opening import prove as old_prove
from native_cluster_masks import GroupHistory
from native_mpt_projection import path_only, verify as original_verify
from native_parent_projection import prove, verify
from native_parent_words import Bank, ZERO, build, factor, xor
from packed_digit_runs import require
from vindex_dated_plan import NativePlan
from vindex_dated_storage import Archive
from vindex_external_audit import NODE, verify_lookup


OUT = Path('tmp/native-parent-words-2026-11-24')


def exhaustive():
    for j in range(1,5):
        options = [*combinations(range(j+1), 2), (j,j)]
        for edges in product(options, repeat=j):
            pivots = {}
            for a, b in edges:
                row = ((1 << a) ^ (1 << b)) & ((1 << j)-1)
                while row:
                    p = row.bit_length()
                    if p not in pivots:
                        pivots[p] = row
                        break
                    row ^= pivots[p]
            reps = factor(edges)
            require(j+1-len(set(reps)) == len(pivots) and all(reps[a] == reps[b] for a,b in edges),
                    'wrong incidence rank on small graph')


def originals(loc, plan, banks):
    rows = [None, *NODE.iter_unpack((loc/'nodes').read_bytes())]
    n = 0
    for parent, (_, _, code, a, b, _) in enumerate(rows[1:], 1):
        if not code:
            continue
        i = plan.id_by_old[parent]
        left, right = plan.id_by_old[a], plan.id_by_old[b]
        require((left,right) == plan.pairs[i], 'unrelated original children')
        expected = xor(rows[a][-1] if rows[a][2] else ZERO, rows[b][-1] if rows[b][2] else ZERO)
        for name, bank in banks.items():
            if name == 'literal':
                for child, v in ((a,left),(b,right)):
                    if rows[child][2]:
                        require(bank.literal(v) == rows[child][-1], 'incorrect stock native child hash')
            else:
                require(bank.edge(i,left,right) == expected, 'incorrect XOR of real native children')
        n += 1
    require(n == plan.branch_rows, 'missing original native parents')
    return n


def study(calls, gold, pins, methods, banks, repeats, seed):
    normal = [methods['old66'](e, names)[0] for e,names in calls]
    band = [methods['named-band1'](e, names)[0] for e,names in calls]
    values = [[v for v,_ in row] for row in gold]
    rng = Random(seed)
    result, scheduled, goals = {}, {}, {}
    for mode, fn in methods.items():
        bank = banks.get(mode)
        if bank:
            bank.word_reads = bank.word_xors = 0
        wires = []
        sender, receiver = Counter(), Counter()
        for (e, names), target, direct, coded in zip(calls, gold, normal, band, strict=True):
            packet, cost = fn(e, names)
            wires.append(packet)
            expected = coded if mode in ('potential','parent-runs','parent-unique','named-band1') else direct
            require(packet == expected, 'different original multiproof encoding or width-one operands')
            both = []
            for reader in (verify, original_verify):
                view, work = reader(pins[e], names, packet)
                require([view.lookup(k, wire=True) for k in names] == target, 'incorrect original /keys proof')
                both.append((work['native_forks'], work['native_leaves'], work['xor_operands']))
            require(both[0] == both[1], 'readers disagree on ordinary native work')
            sender.update(cost)
            receiver.update(dict(zip(('forks','leaves','xor'), both[0], strict=True)))
        if bank:
            sender.update(archive_word_reads=bank.word_reads, archive_word_xors=bank.word_xors)
        def make(f=fn):
            return [f(e,names)[0] for e,names in calls]
        def check(payloads=wires):
            out = []
            for (e,names), packet in zip(calls,payloads,strict=True):
                view, _ = verify(pins[e],names,packet)
                out.append([view.lookup(k) for k in names])
            return out
        result[mode] = dict(bytes=sum(map(len,wires)), sender=dict(sender), receiver=dict(receiver), samples={})
        for phase, fun, target in [('server',make,wires), ('receiver',check,values)]:
            actual, cpu, _ = measure(fun, 1)
            require(actual == target, 'invalid warm result')
            scheduled[mode,phase] = (fun, min(32, max(1, ceil(6000/max(1,cpu)))))
            goals[mode,phase] = target
            result[mode]['samples'][phase] = []
    order = list(scheduled)
    for _ in range(repeats):
        rng.shuffle(order)
        for item in order:
            mode, phase = item
            fn, n = scheduled[item]
            got, cpu, wall = measure(fn, n)
            require(got == goals[item], 'incorrect timed opening')
            result[mode]['samples'][phase].append(dict(cpu_us=cpu, wall_us=wall, iterations=n))
    for x in result.values():
        x['medians_us_per_transaction'] = {p: {k: median(y[k] for y in samples)/len(calls)
                                              for k in ('cpu_us','wall_us')} for p,samples in x['samples'].items()}
    return dict(transactions=len(calls), names=sum(len(ks) for _,ks in calls), positive=sum(v is not None for row in values for v in row),
                questions_sha256=sha256(encode(calls)).hexdigest(), original_sha256=sha256(encode(gold)).hexdigest(), modes=result)


def run(case, core, repeats):
    os.sched_setaffinity(0, {core})
    output, archives = OUT/case, SIDE/(case+'-16')
    loc, dates, rows, raw, posts, signed_size, pins = load(case)
    plan = NativePlan(loc)
    require(plan.roots == pins, 'old stock map history differs')
    costs = build(plan,output)
    bank_names = ('literal','potential','parent-runs','parent-unique')
    template = decode((archives/'native.packet').read_bytes())
    require(template[0] == dates[-1] and template[1] == raw.at(dates[-1]).root and template[3] == pins[-1], 'unrelated signature template')
    issued = sorted({x[0] for x in template[5]} | {x[0] for x in template[6]})
    test = batches(dates,posts,9217)
    grouped = {True:[], False:[]}
    for e,names in test:
        grouped[len(names)==1].append((e,names))
    chosen = []
    for group in grouped.values():
        n = min(16,len(group))
        chosen.extend(group[(len(group)-1)*i//max(1,n-1)] for i in range(n))
    choices = {'dated': sorted(chosen), 'issued': [(len(dates), issued)],
               'one-hole': [(len(dates), decode((SPLIT/case/'all_native.request').read_bytes()))]}
    with ExitStack() as st:
        banks = {k:opened(st,Bank(output/k,plan.identity)) for k in bank_names}
        audited = originals(loc,plan,banks)
        db = opened(st, Archive(archives,loc,'rank-local',leaf_hashes=False,mapped=True,meter=False))
        full = opened(st, Archive(archives/'all-proper',loc,'rank-local',leaf_hashes=False,mapped=True,meter=False))
        legacy = opened(st, OldFiles(loc, True))
        named_path = SPLIT/case/'band-1.bank'
        named = GroupHistory.read(named_path.read_bytes())
        require(db.map.tables['digests'][1] == 0 and named.width == 1, 'unpriced extra native material')
        methods = {'old66': lambda e,ks:old_prove(legacy,e,ks), 'full-dense':lambda e,ks:prove(full,e,ks,literal=full._hash),
                   'literal':lambda e,ks:prove(db,e,ks,literal=banks['literal'].literal),
                   'named-band1':lambda e,ks:path_only(db,e,ks,grouped=named)}
        for k in ('potential','parent-runs','parent-unique'):
            methods[k] = lambda e,ks,bank=banks[k]: prove(db,e,ks,edge=bank.edge)
        common = sum(f.size for f in (db.map, db.meta, *db.store.values()))
        files = {k:common+bank.table.size for k,bank in banks.items()}
        files['full-dense'] = common+full.map.size-db.map.size
        files['named-band1'] = common+named_path.stat().st_size
        files['old66'] = sum(f.size for f in legacy.files.values())+sum((loc/k).stat().st_size for k in ('positions','perfect'))
        raw_loc = PAGES/'go-4096-1024-256'/'original-source' if case == 'go' else loc.parent
        raw_sizes = {k:(raw_loc/k).stat().st_size for k in ('raw.frames','raw.offsets','raw.perfect')}
        costs.update(common_native_files=common, map_and_posting_files=files, shared_original_raw_files=raw_sizes,
                     complete_storage={k:v+sum(raw_sizes.values()) for k,v in files.items()},
                     existing_dense_words=full.map.tables['digests'][1]//32, existing_named_bank=named_path.stat().st_size)
        service = {}
        for label, calls in choices.items():
            gold = [[legacy.lookup(e,k)[:2] for k in names] for e,names in calls]
            for (e,ks), answers in zip(calls,gold,strict=True):
                for k,(v,point) in zip(ks,answers,strict=True):
                    verify_lookup(pins[e],k,v,point)
            service[label] = study(calls,gold,pins,methods,banks,repeats,len(rows))
            print(case,label,service[label]['names'],flush=True)
        packet, _ = methods['potential'](len(dates),issued)
        original_packet = [*template]
        original_packet[4] = packet
        _,_,key,offline = authority(case,dates)
        origin = 'go' if case in ('go','go49152') else case
        note = config('go' if origin == 'go' else 'sabre')[-1].resolve()
        stock = detached(encode(original_packet),issued,origin,note,key.resolve(),offline.resolve())
        for check in (verify,original_verify):
            bad = bytearray(packet)
            bad[-1] ^= 1
            try:
                check(pins[-1],issued,bytes(bad))
            except ValueError:
                pass
            else:
                raise ValueError('altered native parent word accepted')
    save_report(output/'report.json',dict(case=case, records=len(rows), epochs=len(dates), signed_size=signed_size,
                audited_parent_versions=audited, costs=costs, service=service, stock=stock, core=core, repetitions=repeats))


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('case', nargs='?', choices=CASES)
    cli.add_argument('--core', type=int, default=min(os.sched_getaffinity(0)))
    cli.add_argument('--repeats', type=int, default=5)
    args = cli.parse_args()
    if args.case is None:
        exhaustive()
    else:
        require(args.repeats > 0, 'invalid repetition count')
        run(args.case,args.core,args.repeats)
