"""Bound every fixed-grain raw/map placement at a full archive byte ceiling."""

import argparse
from contextlib import closing
from fractions import Fraction
import gzip
from hashlib import sha256
import json
import os
from pathlib import Path

from bench_native_point_cache_gain import FULL
from check_matched_vindex_pages import save_report
from check_vindex_lifetime_cache import RAW
from joint_native_history_exchange import read_map, read_raw
from native_primary_forest_bound import relax, verify
from packed_digit_runs import require
import raw_native_fringe_store as fringe
import raw_priced_runs as runs
from vindex_lifetime_cache import _Words, MAGIC


FIXED = Path('tmp/all-registered-key-windows-2026-11-25')
SELECT = Path('tmp/selectable-native-postings-2026-11-29')
PRIVATE = {'cache', 'raw-runs', 'raw-suffix'}


def limits(folder, ceiling):
    common = sum(f.stat().st_size for f in folder.iterdir() if f.is_file() and f.name not in PRIVATE)
    with closing(_Words(folder/'cache', (MAGIC,))) as words:
        _, bitmap_bytes, nodes, counter_width, mask_width = words.tables['present']
        blocks = (nodes + 8*mask_width - 1) // (8*mask_width)
        require(bitmap_bytes == blocks * (counter_width + mask_width), 'unexpected native bitmap encoding')
    with (folder/'raw-runs').open('rb') as src:
        tag, n, count, _, heights, sw, rw = runs.HEADER.unpack(src.read(runs.HEADER.size))
    require(tag == runs.MAGIC and heights == n.bit_length() and sw == runs.width(n)
            and rw == runs.width(count), 'unexpected aligned raw header')
    # The bitmap body and the two fixed raw headers have these sizes even
    # with no selected words. Grant all other variable metadata for free.
    mandatory = len(MAGIC) + 4 + bitmap_bytes + runs.HEADER.size + heights*sw + fringe.HEADER.size
    require(ceiling >= common+mandatory, 'budget cannot hold the native archive')
    return dict(common_bytes=common, mandatory_index_bytes=mandatory, ceiling=ceiling,
                free_locator_words=(ceiling-common)//32, native_words=(ceiling-common-mandatory)//32)


def transport(case):
    name = FULL[case]
    old = FIXED/name
    overall = SELECT/name
    paid = json.loads((overall/'bytes/plan.json').read_bytes())
    budget = limits(old/'cut-all-keys', paid['disk_budget']['ceiling'])
    data = (old/'full-bound.gz').read_bytes()
    cert = json.loads(gzip.decompress(data))
    replay = json.loads((old/'replayed.json').read_bytes())
    original = json.loads((old/'plan.json').read_bytes())
    fixed = Fraction(int(original['fixed_hashes']), int(original['scale']))
    require(replay['sha256'] == sha256(data).hexdigest() and replay['quota'] == original['quota']
            and Fraction(replay['upper']) == Fraction(original['exact_expected_full_hashes']),
            'different independently verified word-quota source certificate')
    def lower(k):
        return fixed + Fraction(cert['exact_relaxed_priced'] - cert['price']*k, cert['denominator'])
    require(cert['price'] > 0 and lower(replay['quota']) == Fraction(replay['lower']),
            'stored dual price does not reproduce the verified fixed-grain bound')
    new = Fraction(paid['upper'])
    measured = sum(f.stat().st_size for f in (overall/'bytes/cut-all-addresses').iterdir() if f.is_file())
    require(measured == paid['physical_bytes'] <= budget['ceiling'] and float(new) == paid['upper_mean'],
            'joint placement does not meet this physical constraint')
    report = dict(case=case, budget=budget, prior_certificate=replay['sha256'], three_domain_bytes=measured,
                  three_domain_upper=str(new), old_verified_quota=replay['quota'], fixed_work=str(fixed),
                  price=str(Fraction(cert['price'], cert['denominator'])), fixed_lower={})
    for method in ('free_locator_words','native_words'):
        value = lower(budget[method])
        report['fixed_lower'][method] = dict(exact=str(value), mean=float(value),
                                             strictly_above_joint=value>new)
    output = overall/'matched-fixed'
    save_report(output/'transported-bounds.json', report)
    print(case, 'joint', float(new), 'fixed lower', [v['mean'] for v in report['fixed_lower'].values()], flush=True)
    return report


def refit(case, rounds, replay=False):
    from bench_matched_fixed_grain import fixed_problem

    report = transport(case)
    p = fixed_problem(case)
    budget = report['budget']['native_words']
    nraw = len(p.plan.values)
    chosen = read_raw(p.destination, p.plan, RAW/case)
    chosen.update(nraw+m for m in read_map(p.destination/'cache', p.mplan, p.ids))
    target = json.loads((p.folder/'plan.json').read_bytes())
    units = p.graph.denominator * p.graph.nroots
    fixed = Fraction(p.fixed, units)
    require(fixed == Fraction(report['fixed_work']) and len(chosen) <= budget and
            p.ceiling == report['budget']['ceiling'], 'fixed comparator has a different objective or byte cap')
    upper = fixed + Fraction(p.graph.cost(chosen | p.paid), units)
    require(upper == Fraction(target['upper']), 'priced graph differs from matched fixed placement')
    old_price = Fraction(report['price'])
    need, work = p.graph.factors(chosen | p.paid)
    additions = max((need[u]*work[u] for u in range(len(need)) if u not in chosen and u not in p.paid), default=0)
    erasures = min((need[u]*work[u] for u in chosen if u not in p.guard), default=0)
    quote = Fraction(max(1, additions+erasures), 2*units)
    ratio = Fraction(report['old_verified_quota'], budget)
    prices = [quote, old_price*ratio*ratio]
    bounds = {mode:Fraction(data['exact']) for mode,data in report['fixed_lower'].items()}
    witnesses = {mode:'full-bound.gz' for mode in bounds}
    hashes = {}
    for i, trial in enumerate(dict.fromkeys(prices)):
        path = p.folder / ('fixed-byte-dual-' + str(i) + '.gz')
        if not replay:
            lower, cert = relax(p.graph, chosen, budget, trial, prepaid=p.paid, depth=2, rounds=rounds)
            require(verify(p.graph, chosen, budget, cert, prepaid=p.paid, depth=2) == lower, 'fixed byte dual replay failed')
            del cert['progression']
            with gzip.open(path, 'wt') as f:
                json.dump(cert, f, separators=(',', ':'))
        data = path.read_bytes()
        cert = json.loads(gzip.decompress(data))
        lower = verify(p.graph, chosen, budget, cert, prepaid=p.paid, depth=2)
        hashes[path.name] = sha256(data).hexdigest()
        for mode in bounds:
            limit = report['budget'][mode]
            candidate = fixed + lower - Fraction(cert['price'] * (limit-budget), cert['denominator'])
            if candidate > bounds[mode]:
                bounds[mode], witnesses[mode] = candidate, path.name
        print(case, 'price', float(trial), 'fixed lower', float(lower+fixed), flush=True)
    require(max(bounds.values()) <= upper, 'fixed archive falls below its alleged lower bound')
    result = dict(case=case, native_budget=budget, fixed_feasible=str(upper), rounds=rounds, certificates=hashes,
                  fixed_lower={mode:dict(exact=str(v), mean=float(v), winner=witnesses[mode],
                                         strictly_above_joint=v>Fraction(report['three_domain_upper']))
                               for mode,v in bounds.items()})
    path = p.folder/'refitted-bounds.json'
    if replay:
        require(result == json.loads(path.read_bytes()), 'independently reread fixed byte bounds differ')
    else:
        save_report(path, result)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('case', choices=FULL)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--refit', action='store_true')
    mode.add_argument('--replay', action='store_true')
    parser.add_argument('--rounds', type=int, default=16)
    parser.add_argument('--core', type=int)
    args = parser.parse_args()
    if args.core is not None:
        os.sched_setaffinity(0, {args.core})
    if args.refit or args.replay:
        require(args.rounds > 0, 'require a positive number of fit iterations')
        refit(args.case, args.rounds, args.replay)
    else:
        transport(args.case)
