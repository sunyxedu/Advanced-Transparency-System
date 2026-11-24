"""Interleaved native proof generation and receipt-side verification on fixed genuine requests."""

import argparse
from contextlib import ExitStack
from hashlib import sha256
from math import ceil
import os
from pathlib import Path
from random import Random
from statistics import median
from time import perf_counter_ns, process_time_ns

from bench_vindex_dated_storage import Original as OriginalFiles
from check_matched_vindex_pages import save_report
from check_signed_mpt_projection import AREA as LITERAL
from check_split_native_release import AREA as SPLITS, target_sets
from check_version_page_service import load
from external_prefix_caps import decode, encode
from native66_shared_opening import prove
from native_mpt_projection import Original as SnapshotShape, path_only, verify
from native_split_history import SplitHistory
from packed_digit_runs import require
from vindex_dated_storage import Archive, _Sections
from vindex_external_audit import verify_lookup


OUT = Path('tmp/split-native-matched-cpu-2026-11-24')


def opened(stack, db):
    stack.callback(db.close)
    return db


def request_shape(db, epoch, extra):
    # This disposable copy is only for issuing public requests and independently counting XORs.
    shape = SnapshotShape(db, epoch)
    public = target_sets(shape, extra)
    sets = {'largest_one_hole': public['largest_one_hole'], 'sparse': public['sparse'],
            'issued_names': extra}
    out = {}
    for label, names in sets.items():
        seen = shape.coverage(names)
        holes = []
        search = [(0, -1)]
        while search:
            i, parent = search.pop()
            if i not in seen:
                holes.append((parent, shape.bits[i] is None, shape.tree.mass[i]))
            elif shape.bits[i] is not None:
                search.extend(((shape.tree.right[i], shape.bits[i]), (i+1, shape.bits[i])))
        b = min((parent for parent, _, _ in holes), default=-1)
        out[label] = names, dict(hidden_leaves=sum(size for _, _, size in holes), hidden=len(holes),
                                 largest_hidden=max((size for _, _, size in holes), default=0),
                                 split_enc_xors=sum(parent == b and is_leaf for parent, is_leaf, _ in holes))
    return out


def measure(fn, n):
    cpu, wall = process_time_ns(), perf_counter_ns()
    for _ in range(n):
        result = fn()
    return result, (process_time_ns()-cpu)/n/1000, (perf_counter_ns()-wall)/n/1000


def serving(stack, loc, case):
    folder = LITERAL / (case+'-16')
    nohash = opened(stack, Archive(folder, loc, 'rank-local', leaf_hashes=False, mapped=True, meter=False))
    full = opened(stack, Archive(folder/'all-proper', loc, 'rank-local', leaf_hashes=False, mapped=True, meter=False))
    small = opened(stack, _Sections(folder/'small-native', (b'VIsmall1',), mapped=True, meter=False))
    legacy = opened(stack, OriginalFiles(loc, True))
    begin = process_time_ns()
    data = (SPLITS/case/'split.bank').read_bytes()
    bank = SplitHistory.read(data)
    bank_us = (process_time_ns()-begin)/1000
    require(nohash.map.tables['digests'][1] == 0 and full.map.tables['digests'][1] == 32*full.j,
            'different native primitive custody')

    def threshold(i):
        now = small.rank('mask', i)
        prior = small.rank('mask', i-1) if i else 0
        return small.digest('hashes', now-1) if now > prior else None

    modes = {'old66': lambda e, k: prove(legacy, e, k),
             'proper': lambda e, k: path_only(full, e, k, cached=full._hash),
             'leaf': lambda e, k: path_only(nohash, e, k),
             'threshold16': lambda e, k: path_only(nohash, e, k, cached=threshold),
             'split': lambda e, k: path_only(nohash, e, k, parent_xor=bank.get),
             'split+threshold16': lambda e, k: path_only(nohash, e, k, cached=threshold, parent_xor=bank.get)}
    base = sum(f.size for f in (nohash.meta, nohash.map, *nohash.store.values()))
    # Positions/perfect belong to the original per-key posting store, and remain required for full service.
    legacy_files = sum(f.size for f in legacy.files.values()) + sum((loc/k).stat().st_size for k in ('positions','perfect'))
    sizes = dict(old66=legacy_files, proper=base+full.map.size-nohash.map.size, leaf=base,
                 threshold16=base+small.size, split=base+len(data))
    sizes['split+threshold16'] = sizes['threshold16']+len(data)
    costs = dict(original_posting_and_map_files=sizes, base_without_native_proper_hashes=base,
                 all_proper_words=full.j, threshold_words=small.tables['hashes'][1]//32,
                 threshold_archive_bytes=small.size, split_archive_bytes=len(data), split_open_cpu_us=bank_us,
                 split_values=sum(len(dates) for dates, _ in bank.series.values()))
    return modes, legacy, costs


def assay(epoch, names, geometry, root, modes, legacy, repeats, target_us, seed):
    gold = [legacy.lookup(epoch, k)[:2] for k in names]
    for k, (v, point) in zip(names, gold, strict=True):
        verify_lookup(root, k, v, point)
    original, _ = modes['old66'](epoch, names)
    answers = tuple(v for v, _ in gold)
    samples, expected, calls = {}, {}, {}
    for mode, serve in modes.items():
        wire, work = serve(epoch, names)
        require(len(wire) == len(original) and (mode.startswith('split') or wire == original),
                'changed native literal packet')
        view, checks = verify(root, names, wire)
        require([view.lookup(k, wire=True) for k in names] == gold and work['hidden_frontiers'] == geometry['hidden'],
                'native proof bytes or values differ from original')
        def create(fn=serve):
            return fn(epoch, names)[0]
        def receive(packet=wire):
            v, _ = verify(root, names, packet)
            return tuple(v.lookup(k) for k in names)
        def authenticate(packet=wire):
            return verify(root, names, packet)[0].root
        samples[mode] = dict(server=dict(work), receiver=dict(checks), bytes=len(wire),
                             packet_sha256=sha256(wire).hexdigest(),
                             sender_xors=geometry['split_enc_xors'] if work['split_mask_words'] else 0,
                             receiver_xors=checks['xor_operands'], measurements={})
        for phase, fn, target in [('server', create, wire), ('receiver', receive, answers),
                                  ('verify', authenticate, root)]:
            value, warm, _ = measure(fn, 1)
            require(value == target, 'incorrect warm native result')
            i = (mode, phase)
            calls[i] = fn, min(96, max(1, ceil(target_us/max(warm, 1))))
            expected[i] = target
            samples[mode]['measurements'][phase] = []
    # Every operation is rotated through the same pinned worker with warm code and OS caches.
    rng = Random(seed)
    order = list(calls)
    for _ in range(repeats):
        rng.shuffle(order)
        for i in order:
            mode, phase = i
            fn, n = calls[i]
            value, cpu, wall = measure(fn, n)
            require(value == expected[i], 'incorrect timed native proof or named response')
            samples[mode]['measurements'][phase].append(dict(cpu_us=cpu, wall_us=wall, iterations=n))
    for record in samples.values():
        record['median_us'] = {phase: {timer: median(s[timer] for s in series) for timer in ('cpu_us','wall_us')}
                               for phase, series in record['measurements'].items()}
    return dict(queries=len(names), query_sha256=sha256(encode(names)).hexdigest(),
                original_point_sha256=sha256(encode(gold)).hexdigest(), geometry=geometry, modes=samples)


def run(case, core, repeats, target_us, latest_only):
    os.sched_setaffinity(0, {core})
    loc, dates, rows, raw, _, signed_size, pins = load(case)
    folder = LITERAL / (case+'-16')
    template = decode((folder/'native.packet').read_bytes())
    extra = sorted({item[0] for item in template[5]} | {item[0] for item in template[6]})
    require(template[0] == dates[-1] and template[1] == raw.at(dates[-1]).root and template[3] == pins[-1],
            'independent genuine original root differs')
    epochs = [len(dates)] if latest_only else sorted({(len(dates)+1)//2, len(dates)})
    selector = Archive(folder, loc, 'rank-local', leaf_hashes=False, mapped=True, meter=False)
    try:
        requests = {e: request_shape(selector, e, extra) for e in epochs}
    finally:
        selector.close()
    require(requests[len(dates)]['largest_one_hole'][0] == decode((SPLITS/case/'request').read_bytes()),
            'different public large-hole request')
    panels = {}
    with ExitStack() as stack:
        modes, legacy, costs = serving(stack, loc, case)
        for e in epochs:
            for family, (names, kind) in requests[e].items():
                study = assay(e, names, kind, pins[e], modes, legacy, repeats, target_us, e+98)
                panels[f'{dates[e-1]}/{family}'] = study
                print(case, dates[e-1], family, len(names),
                      {mode: round(study['modes'][mode]['median_us']['server']['cpu_us']) for mode in modes},
                      flush=True)
    report = dict(case=case, signed_source_size=signed_size, raw_rows=len(rows), epoch_count=len(dates),
                  core=core, repetitions=repeats, target_us=target_us, costs=costs, panels=panels,
                  scope='Same archived root, native point opening and named answers. The literal old66 control also '
                        'retains every original leaf label. Other controls share primitive terminal fields and '
                        'derive all hidden leaf digests. All timed servers start from the historical root slot. '
                        'Receiver includes verifying the root and returning all named values. Verify-only includes '
                        'the existing mandatory route checks. The approved source, signatures and request creation '
                        'are outside these intervals. Retained split words are loaded on open, priced separately.')
    save_report(OUT/(case+'.json'), report)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('case', choices=('go49152','argon'))
    cli.add_argument('--core', type=int, required=True)
    cli.add_argument('--repeats', type=int, default=7)
    cli.add_argument('--target-us', type=int, default=12000)
    cli.add_argument('--latest-only', action='store_true')
    args = cli.parse_args()
    require(args.repeats > 0 and args.target_us > 0, 'invalid timing schedule')
    run(args.case, args.core, args.repeats, args.target_us, args.latest_only)
