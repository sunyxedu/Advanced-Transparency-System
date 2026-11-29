"""Fit the original fixed POST format to the identical six-way workload and full-file byte cap."""

import argparse
from fractions import Fraction
import json
from math import lcm
import os
from types import SimpleNamespace

from all_key_posting_windows import all_posting
from bench_all_key_window_archive import AREA as FIXED, ARCHIVES, law_sample, profiles
from bench_backward_radix_store import Native
from bench_combined_native_archive import link
from bench_native_block_price import problem
from bench_native_point_cache_gain import FULL
from bench_selectable_posting_archive import OUT
from causal_raw_levels import count_at
from check_matched_vindex_pages import save_report
from check_version_page_service import load
from check_vindex_dated_storage import LARGE, OLD
from check_vindex_lifetime_cache import NAMES, RAW
from external_prefix_caps import encode
from joint_native_history_exchange import read_map, read_raw
from native_exchange_batches import improve_batch
from native_point_cache_gain import Jobs, native_graph
from native_storage_evictions import reduce_bytes
from native_window_workload import posting_weights, questions, replay
from packed_digit_runs import require
from raw_native_fringe_store import write as write_raw
from raw_priced_runs import width
from raw_rfc_lifetimes import perfect_address
from vindex_dated_plan import NativePlan
from vindex_lifetime_cache import write_cache
from window_profile_sweep import compile_monotone_families


def physical_bytes(folder):
    return sum(p.stat().st_size for p in folder.rglob('*') if p.is_file())


def causal_words(folder, plan):
    result = set()
    for h in range(plan.n.bit_length()):
        count = count_at(plan.n, h)
        if count:
            words = (folder / 'raw-levels' / str(h)).read_bytes()
            require(len(words) >= 32 * count, 'short original causal height file')
            for i in range(count):
                u = perfect_address((i + 1) << h, h)
                require(words[32 * i:32 * (i + 1)] == plan.values[u], 'causal height contains another original digest')
                if u not in plan.pin_ids:
                    result.add(u)
    return result


def fixed_problem(case):
    _, _, _, _, posts, _, pins = load(case)
    dates, rows, raw, signed_size, _, plan, _, rjob, _, paid, _, _, _, causal, _, _ = problem(case, False, True)
    name = FULL[case]
    reference = json.loads((OUT / name / 'bytes' / 'plan.json').read_bytes())
    source = FIXED / name / 'cut-all-keys'
    greedy = ARCHIVES / name / 'cut-greedy-causal'
    folder = OUT / name / 'matched-fixed'
    destination = folder / 'cut-fixed-grain'
    with Native(source) as reader:
        grain = reader.common.grain
    mplan = NativePlan(LARGE if case == 'go' else OLD / NAMES[case] / 'dated')
    edges, roots, _, ids = native_graph(mplan)
    weights = posting_weights(mplan, ids, grain)
    mjob = Jobs(edges, roots, weights=weights, scale_points=True)
    families = profiles(dates, posts, mjob, roots)
    rates, stats = compile_monotone_families(plan, posts, families)
    post_work, _ = all_posting(dates, posts, families, grain)
    denominator = lcm(rjob.denominator, mjob.denominator)
    raw_factor, key_factor = denominator // rjob.denominator, denominator // mjob.denominator
    nraw = len(plan.values)
    graph = Jobs([*rjob.child, *(tuple(nraw + c for c in pair) for pair in edges)], [],
                 weights=[1] * nraw + weights, scale_points=True)
    graph.base = [x * raw_factor + y * key_factor for x, y in zip(rjob.base, rates, strict=True)]
    graph.base.extend(4 * x * key_factor for x in mjob.base)
    graph.denominator, graph.nroots = denominator, 6 * len(dates)
    fixed = (post_work + stats['fixed_outer']) * key_factor
    scale = graph.denominator * graph.nroots
    start = read_raw(source, plan, RAW / case) | {nraw + v for v in read_map(source / 'cache', mplan, ids)}
    old = Fraction(fixed + graph.cost(paid | start), scale)
    require(old == Fraction(reference['fixed_grain_expected']) ==
            Fraction(json.loads((FIXED / name / 'plan.json').read_bytes())['exact_expected_full_hashes']),
            'the restored fixed objective differs from the independent historic compiler')
    initial = causal | {nraw + v for v in read_map(greedy / 'cache', mplan, ids)}
    require(causal_words(greedy, plan) == causal and
            abs(float(Fraction(fixed + graph.cost(paid | initial), scale)) - reference['larger_greedy_mean']) < 1e-12,
            'the comparison changed the full-budget causal original placement')
    guard = {u for u in causal if plan.span_size(u) >= 4 * (plan._first[u] + plan.span_size(u) + 1).bit_length()}
    require(len(guard) == reference['guaranteed_raw_words'], 'different positional time floor')
    return SimpleNamespace(graph=graph, fixed=fixed, key_factor=key_factor, fixed_outer=stats['fixed_outer'],
                           paid=paid, scale=scale, plan=plan, mplan=mplan, ids=ids,
                           source=source, destination=destination, ceiling=reference['disk_budget']['ceiling'],
                           dates=dates, rows=rows, raw=raw, posts=posts, pins=pins, greedy=greedy, families=families,
                           initial=initial, guard=guard, folder=folder, reference=reference, name=name, case=case,
                           signed_size=signed_size, start=start, grain=grain)


def materialize(p, chosen):
    dest = p.destination
    dest.mkdir(parents=True, exist_ok=True)
    for f in p.source.iterdir():
        if f.is_file() and f.name not in ('cache', 'raw-runs', 'raw-suffix'):
            link(f, dest / f.name)
    nraw = len(p.plan.values)
    raw = {u for u in chosen if u < nraw}
    directory = {u - nraw for u in chosen if u >= nraw}
    write_raw(dest, p.plan, raw)
    write_cache(p.mplan, dest / 'cache', {p.ids[i] for i in directory}, [], [])
    return physical_bytes(dest)


def restored(p):
    return read_raw(p.destination, p.plan, RAW / p.case) | {
        len(p.plan.values) + u for u in read_map(p.destination / 'cache', p.mplan, p.ids)}


class LayoutSize:
    """Exact file-size change, including run splits, packed ranks and the map CBOR length."""
    def __init__(self, plan, chosen):
        self.plan, self.chosen = plan, chosen.copy()
        self.complete = sum(u < plan.perfect_count for u in chosen)
        self.directory = sum(u >= len(plan.values) for u in chosen)
        self.coordinate = 2 * width(plan.n)
        self.runs = sum(self.neighbors(u)[0] not in chosen for u in chosen if u < plan.perfect_count)

    def neighbors(self, u):
        plan = self.plan
        a, w = plan._first[u], plan._size[u]
        h = w.bit_length() - 1
        return (perfect_address(a, h) if a else -1,
                perfect_address(a + 2 * w, h) if a + 2 * w <= plan.n else -1)

    def price(self, u):
        if u >= len(self.plan.values):
            words = 32 * self.directory
            return 32 + len(encode(words + 32)) - len(encode(words)), 0
        if u >= self.plan.perfect_count:
            return 48, 0
        one, two = self.neighbors(u)
        change = 1 - (one in self.chosen) - (two in self.chosen)
        current, following = width(self.complete), width(self.complete + 1)
        return 32 + change * (self.coordinate + following) + self.runs * (following - current), change

    def add(self, u, change):
        self.chosen.add(u)
        if u >= len(self.plan.values):
            self.directory += 1
        elif u < self.plan.perfect_count:
            self.complete += 1
            self.runs += change


def fill(p, chosen, size):
    layout = LayoutSize(p.plan, chosen)
    slack = p.ceiling - size
    floor = 32 - 2 * width(p.plan.n) - width(p.plan.perfect_count)
    require(floor > 0 and slack >= 0, 'invalid physical slack')
    if slack >= floor:
        order, _, _ = p.graph.greedy(slack // floor + 1, pinned=p.paid | chosen)
        for u in order:
            cost, change = layout.price(u)
            if cost <= slack:
                layout.add(u, change)
                slack -= cost
            if slack < floor:
                break
    while slack >= floor:
        need, work = p.graph.factors(p.paid | layout.chosen)
        best = None
        for u in range(len(need)):
            if u in layout.chosen or u in p.paid or not need[u]:
                continue
            cost, change = layout.price(u)
            if cost <= slack:
                candidate = (need[u] * work[u], -u, cost, change)
                if best is None or candidate > best:
                    best = candidate
        if best is None:
            break
        _, rev, cost, change = best
        layout.add(-rev, change)
        slack -= cost
    return layout.chosen, p.ceiling - slack


def place(p):
    def mean(kept):
        return Fraction(p.fixed + p.graph.cost(p.paid | kept), p.scale)
    _, chosen, changes = improve_batch(p.graph, p.initial - p.guard, p.paid | p.guard)
    chosen |= p.guard
    before = materialize(p, chosen)
    guaranteed_complete = 32 - 2 * width(p.plan.n) - width(p.plan.perfect_count)
    def reclaim(u):
        if u < p.plan.perfect_count:
            return guaranteed_complete
        return 48 if u < len(p.plan.values) else 32
    reduced, eviction = reduce_bytes(p.graph, chosen, p.paid, p.guard, max(0, before - p.ceiling), reclaim)
    after = materialize(p, reduced)
    require(after <= p.ceiling and before - after >= eviction['guaranteed_bytes_reclaimed'],
            'physical reduction missed its specified byte target')
    final, predicted_size = fill(p, reduced, after)
    size = materialize(p, final)
    require(size == predicted_size and size <= p.ceiling and p.guard <= final and restored(p) == final,
            'restored fixed-grain addresses or physical size differ from their predictions')
    require(os.path.samefile(p.source / 'post-perfect', p.destination / 'post-perfect') and
            not (p.destination / 'post-select').exists(), 'fixed native posting layout changed')
    with Native(p.destination) as reader:
        require(reader.common.grain == p.grain and reader.common.authority()[-1] == p.dates,
                'original reader reopened a different posting grain or calendar')
    matched = mean(final)
    nraw = sum(u < len(p.plan.values) for u in final)
    selected_result = Fraction(p.reference['upper'])
    save_report(p.folder / 'plan.json', dict(case=p.case, signed_size=p.signed_size, issued=len(p.dates),
                upper=str(matched), upper_mean=float(matched), ceiling=p.ceiling, physical_bytes=size,
                slack=p.ceiling - size, guaranteed_raw_words=len(p.guard), grain=p.grain,
                raw_words=nraw, map_words=len(final) - nraw, post_words=(p.source / 'post-perfect').stat().st_size // 32,
                quota=len(final), fixed_numerator=str(p.fixed), scale=str(p.scale),
                larger_initial_bytes=physical_bytes(p.greedy), larger_initial_mean=float(mean(p.initial)),
                local_exchange_count=len(changes['swaps']), local_exchange_passes=changes['passes'],
                bytes_before_reduction=before, bytes_after_reduction=after, additions=len(final) - len(reduced),
                eviction=eviction, source_population_mean=float(mean(p.start)),
                three_domain_upper=str(selected_result), three_domain_mean=float(selected_result),
                three_domain_bytes=p.reference['physical_bytes'], source_directory=str(p.source),
                full_budget_initial_directory=str(p.greedy), archive=str(p.destination)))
    print(p.case, 'published fixed grain', size, 'of', p.ceiling, 'mean', float(matched), 'selected mean',
          float(selected_result), flush=True)
    return final


def verify(p, kept):
    record = json.loads((p.folder / 'plan.json').read_bytes())
    require(Fraction(record['upper']) == Fraction(p.fixed + p.graph.cost(p.paid | kept), p.scale) and
            record['physical_bytes'] == physical_bytes(p.destination) <= p.ceiling, 'stored fixed policy changed')
    ref = json.loads((FIXED / p.name / 'verified-windows.json').read_bytes())
    joint = json.loads((OUT / p.name / 'bytes' / 'verified.json').read_bytes())
    results = {}
    for label, tasks in (('uniform-source-law', law_sample(p.dates, p.posts, p.families, 416503)),
                         ('held-out mixed', questions(p.dates, p.posts, 542993))):
        args = (tasks, p.dates, p.pins, p.rows, p.raw, p.plan, p.mplan, p.ids, p.posts)
        capture = replay(p.source, *args, capture=True)
        p.graph.base = capture['raw_base'] + capture['map_base']
        predicted = capture['fixed'] + p.graph.cost(p.paid | kept)
        actual = replay(p.destination, *args, capture=False)
        require(actual['actual'] == predicted and actual['output'] == capture['output'] == ref[label]['wire_sha256']
                == joint[label]['proof_sha256'] and actual['inventory'] == joint[label]['inventory'],
                'the actual fixed-store proof changed bytes or charged different SHA calls')
        results[label] = dict(hashes=predicted, three_domain=joint[label]['hashes'], inventory=actual['inventory'],
                              proof_sha256=actual['output'])
    save_report(p.folder / 'verified.json', results)
    print(p.case, 'verified same native packets', {k: v['hashes'] for k, v in results.items()}, flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('case', choices=FULL)
    parser.add_argument('--core', type=int, required=True)
    parser.add_argument('--phase', choices=('both', 'place', 'verify'), default='both')
    args = parser.parse_args()
    os.sched_setaffinity(0, {args.core})
    instance = fixed_problem(args.case)
    chosen = place(instance) if args.phase != 'verify' else restored(instance)
    if args.phase != 'place':
        verify(instance, chosen)
