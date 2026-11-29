"""Verify arbitrary multi-key raw disclosures, point paths and consistency at signed source prefixes."""

import argparse
from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
from random import Random
from types import SimpleNamespace
from unittest.mock import patch

from bench_backward_radix_store import Native, native_verify
from bench_combined_native_archive import authority
from bench_native_point_cache_gain import FULL
from bench_selectable_posting_archive import OUT
from check_matched_vindex_pages import save_report
from check_shared_window_genesis import config
from check_version_page_service import load
from check_vindex_lifetime_cache import RAW
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode
from joint_native_history_exchange import read_raw
from native_consistency_cache import coded
from native_explicit_frontiers import RfcCalendar, compile_explicit_frontiers
from native_sparse_frontiers import compile_sparse_frontiers
from raw_rfc_lifetimes import RawPlan
from rfc_catalog_query import consistency_path, inclusion_path, verify_consistency, verify_inclusion


def requests(dates, posts):
    rng = Random(943517)
    by_row = defaultdict(list)
    for key, seq in posts.items():
        for pos in seq:
            by_row[pos].append(key)
    occupied = sorted(by_row)
    absent = b'!!absent-explicit-window!!'
    assert absent not in posts
    indices = sorted({j * (len(dates)-1) // 47 for j in range(48)})
    rows = []
    for e in indices:
        size = dates[e]
        count = bisect_left(occupied, size)
        inputs = []
        if count:
            p = occupied[rng.randrange(count)]
            key = by_row[p][0]
            other = by_row[p][-1] if len(by_row[p]) > 1 else by_row[occupied[rng.randrange(count)]][0]
            lo, hi = max(0, p-rng.randrange(96)), min(size, p+1+rng.randrange(96))
            inputs = [(key, lo, hi, False), (other, lo, hi, False), (key, 0, p+1, True)]
        inputs.append((absent, 0, size, False))
        hit_lists = []
        for key, lo, hi, latest in inputs:
            seq = posts.get(key, ())
            a, b = bisect_left(seq, lo), bisect_left(seq, hi)
            hit_lists.append(tuple(seq[max(a, b-1) if latest else a:b]))
        rows.extend((('named', e, inputs, hit_lists), ('point', e, rng.randrange(size), None),
                     ('consistency', e, dates[rng.randrange(e)] if e else 0, None)))
    rng.shuffle(rows)
    return rows


def physical(folder, tasks, dates, maps, records, native, plan):
    direct = [0] * len(plan.values)
    fresh = total_bytes = 0
    identity = sha256()
    with Native(folder) as db:
        for kind, e, arg, expected in tasks:
            n = dates[e]
            db.held_map_root = maps[e+1]
            db.common.begin_query()
            raw_read = db.common.raw_root
            def count(a, w):
                direct[coded(plan, e, a, w)] += 1
                return raw_read(a, w)
            cut = SimpleNamespace(n=n, root=plan.roots[e], subroot=count)
            if kind == 'named':
                with patch.object(db.common, 'raw_root', count):
                    packet = db.proof(e+1, n, cut.root, arg)
                answer = native_verify(maps[e+1], n, cut.root, arg, packet)
                assert answer == [[(p, records[p]) for p in seq] for seq in expected]
            elif kind == 'point':
                packet = [db.common.raw(arg), inclusion_path(cut, arg)]
                assert packet[0] == records[arg]
                verify_inclusion(n, arg, TreeHash.leaf(packet[0]), cut.root, packet[1])
            else:
                packet = consistency_path(cut, arg)
                verify_consistency(arg, n, native.at(arg).root, cut.root, packet)
            work = db.common.raw_backend.work
            fresh += work.get('hashes', work.get('join_hashes', 0) + work.get('leaf_hashes', 0))
            wire = encode(packet)
            total_bytes += len(wire)
            identity.update(sha256(wire).digest())
    return direct, fresh, total_bytes, identity.hexdigest()


def run(case):
    _, dates, records, tree, posts, signed, maps = load(case)
    plan = RawPlan(records, dates)
    area = OUT / FULL[case]
    controls = {'fixed':area / 'cut-original-population', 'byte_capped':area / 'bytes/cut-all-addresses'}
    origin = 'go' if case.startswith('go') else case
    _, trust, _, wasm, driver, notes = config('go' if origin == 'go' else 'sabre')
    registry = [origin, trust.policy, *[str(p.resolve()) for p in (wasm, driver, notes)]]
    assert authority(controls['fixed'], maps, dates, plan.roots, registry) == signed
    tasks = requests(dates, posts)
    batches, points, old = [], [], []
    logical_returns = repeated = 0
    for kind, e, arg, hit_lists in tasks:
        if kind == 'named':
            unique = sorted({p for group in hit_lists for p in group})
            logical_returns += len(unique)
            repeated += sum(map(len, hit_lists)) - len(unique)
            batches.append((e, unique, 1))
        elif kind == 'point':
            points.append((e, arg, 1))
        else:
            old.append((arg, e, 1))
    calendar = RfcCalendar(dates)
    direct, meta = compile_explicit_frontiers(calendar, batches, old, points=points)
    sparse, sparse_stats = compile_sparse_frontiers(calendar, batches, old, points=points)
    assert sparse == {i:rate for i, rate in enumerate(direct) if rate}
    assert sparse_stats['returned'] == {i:rate for i, rate in enumerate(meta['returned']) if rate}
    assert all(meta[k] == sparse_stats[k] for k in meta if k != 'returned')
    assert sum(meta['returned']) == logical_returns and repeated > 0
    expected_wire = None
    results = {}
    for label, folder in controls.items():
        observed, fresh, size, wire = physical(folder, tasks, dates, maps, records, tree, plan)
        assert observed == direct
        if expected_wire is None:
            expected_wire = wire
        assert expected_wire == wire
        kept = read_raw(folder, plan, RAW / case) | {coded(plan, e, 0, n) for e, n in enumerate(dates)}
        costs = []
        for u, (e, a, w) in enumerate(zip(plan.birth, plan._first, plan._size, strict=True)):
            if u in kept:
                costs.append(0)
            elif w == 1:
                costs.append(1)
            else:
                k = 1 << ((w-1).bit_length()-1)
                costs.append(1 + costs[coded(plan, e, a, k)] + costs[coded(plan, e, a+k, w-k)])
        assert fresh == sum(c*d for c, d in zip(costs, direct, strict=True))
        results[label] = dict(raw_rebuild_hashes=fresh, proof_bytes=size)
    report = dict(case=case, signed_size=signed, calendar=len(dates), tested_dates=len(batches), requests=len(tasks),
                  raw_addresses=len(direct), raw_reads=sum(direct), returned_distinct=logical_returns,
                  overlapping_returns=repeated, fixed_outer=meta['fixed_outer'], proof_sha256=expected_wire, layouts=results)
    save_report(Path('tmp/explicit-native-frontiers-2026-11-29') / (case+'-signed.json'), report)
    print(report, flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('case', choices=FULL)
    run(parser.parse_args().case)
