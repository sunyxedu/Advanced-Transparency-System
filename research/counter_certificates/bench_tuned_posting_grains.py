"""Fit every native POST grain under the same complete disk limit and replay the best archive."""

import argparse
from contextlib import closing
from copy import copy
from fractions import Fraction
from hashlib import sha256
from itertools import accumulate, chain
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from backward_radix_store import Common, SHARED, U64, _perfect_count, _push
from bench_all_key_window_archive import AREA as FIXED, law_sample
from bench_backward_radix_store import Native
from bench_combined_native_archive import link
from bench_matched_fixed_grain import fill, fixed_problem, materialize, physical_bytes, restored
from bench_native_point_cache_gain import FULL
from bench_selectable_posting_archive import OUT
from certify_native_grains import grain_screen, index_bytes
from check_matched_vindex_pages import save_report
from ct_cold_disclosure import TreeHash
from native_exchange_batches import improve_batch
from native_storage_evictions import reduce_bytes
from native_window_workload import posting_weights, questions, replay
from packed_digit_runs import require
from raw_priced_runs import width
from vindex_dated_storage import _Sections, _packed, _write


def source_sequences(p, lists):
    seqs = [(), *(p.posts[k] for k in sorted(p.posts) if p.posts[k])]
    require([len(seq) for seq in seqs] == lists, 'original posting slots have different lengths')
    with closing(_Sections(p.source / 'data-index', (SHARED,), meter=False)) as old:
        start, size, count, bits = old.tables['positions']
        packed, meta = _packed(chain.from_iterable(seqs), width=bits)
        require(meta == [count, bits] and packed == old.take(start, size),
                'the mapped posting list differs from the original source position bytes')
    return seqs


def write_regular(p, source, lists, seqs, grain, entry):
    source.mkdir(parents=True, exist_ok=True)
    private = {'cache', 'raw-runs', 'raw-suffix', 'data-index', 'post-perfect'}
    require(not (p.source / 'post-select').exists(), 'expected the original regular archive')
    for path in p.source.iterdir():
        if path.is_file() and path.name not in private:
            link(path, source / path.name)
    if grain == p.grain:
        for name in ('post-perfect', 'data-index'):
            link(p.source / name, source / name)
    else:
        with TemporaryDirectory(dir=source) as temp:
            work = Path(temp)
            with (work / 'post-perfect').open('wb') as hashes:
                for seq in seqs:
                    peaks = []
                    for i, position in enumerate(seq):
                        _push(hashes, peaks, i, TreeHash.leaf(U64.pack(position)), grain, TreeHash.join)
            offsets = accumulate((_perfect_count(size, grain) for size in lists), initial=0)
            with closing(_Sections(p.source / 'data-index', (SHARED,), meter=False)) as original:
                config = original.config.copy()
                config[2] = grain
                sections = {}
                for name, (first, length, *meta) in sorted(original.tables.items(), key=lambda row: row[1][0]):
                    sections[name] = (_packed(offsets) if name == 'perfect_starts' else
                                      (original.take(first, length), meta))
            _write(work / 'data-index', SHARED, config, sections)
            for name in ('post-perfect', 'data-index'):
                (work / name).replace(source / name)
    byte_count = (source / 'post-perfect').stat().st_size
    require(byte_count == 32 * entry['post_words'], 'incomplete regular POST digest file')
    measured = (source / 'data-index').stat().st_size, byte_count // 32
    require(measured == (entry['index_bytes'], entry['post_words']) == index_bytes(p.source / 'data-index', lists, grain),
            'stored regular POST words or index bytes differ from the independent screen')


def variant(base, grain, report):
    p = copy(base)
    area = base.folder / 'tuned-grains' / str(grain)
    p.source, p.destination, p.grain = area / 'regular-source', area / 'cut-tuned-grain', grain
    p.graph = copy(base.graph)
    p.graph.weights = [1] * len(p.plan.values) + posting_weights(p.mplan, p.ids, grain)
    fixed = Fraction(report['fixed']) * p.scale
    require(fixed.denominator == 1, 'regular POST numerator has an unexpected denominator')
    p.fixed = fixed.numerator
    return p


def mean(p, chosen):
    return Fraction(p.fixed + p.graph.cost(p.paid | chosen), p.scale)


def install(p, chosen, *, predicted=None):
    size = materialize(p, chosen)
    require(size <= p.ceiling and (predicted is None or size == predicted), 'incorrect predicted archive bytes')
    require(p.guard <= chosen and restored(p) == chosen, 'restored regular source has different guard or addresses')
    with Native(p.destination) as reader:
        require(reader.common.grain == p.grain and reader.common.authority()[-1] == p.dates,
                'regular archive reopens with a different POST grain or signed calendar')
    return size


def exchange(p, chosen):
    old_cost = mean(p, chosen)
    _, after, steps = improve_batch(p.graph, chosen - p.guard, p.paid | p.guard)
    after |= p.guard
    size = materialize(p, after)
    if size > p.ceiling:
        raw_min = 32 - 2 * width(p.plan.n) - width(p.plan.perfect_count)

        def reclaimed(u):
            if u < p.plan.perfect_count:
                return raw_min
            return 48 if u < len(p.plan.values) else 32

        after, _ = reduce_bytes(p.graph, after, p.paid, p.guard, size - p.ceiling, reclaimed)
        size = materialize(p, after)
    after, predicted = fill(p, after, size)
    new_cost = mean(p, after)
    accepted = new_cost < old_cost
    if accepted:
        size = install(p, after, predicted=predicted)
    else:
        after = chosen
        size = install(p, chosen)
    return after, size, dict(swaps=len(steps['swaps']), candidate=str(new_cost), improved=accepted)


def verify(p, chosen, expected):
    require(mean(p, chosen) == expected, 'stored and reported mean differ')
    selected = json.loads((OUT / p.name / 'bytes' / 'verified.json').read_bytes())
    reference = json.loads((FIXED / p.name / 'verified-windows.json').read_bytes())
    answer = {}
    graph = copy(p.graph)
    for label, jobs in (('uniform-source-law', law_sample(p.dates, p.posts, p.families, 416503)),
                        ('held-out mixed', questions(p.dates, p.posts, 542993))):
        args = (jobs, p.dates, p.pins, p.rows, p.raw, p.plan, p.mplan, p.ids, p.posts)
        # Capture from this grain: fixed work includes its target and guarded POST calls.
        captured = replay(p.destination, *args, capture=True)
        graph.base = captured['raw_base'] + captured['map_base']
        predicted = captured['fixed'] + graph.cost(p.paid | chosen)
        actual = replay(p.destination, *args, capture=False)
        require(predicted == actual['actual'] and actual['inventory'] == selected[label]['inventory'] and
                actual['output'] == captured['output'] == selected[label]['proof_sha256'] == reference[label]['wire_sha256'],
                'the physical regular reader disagrees on true hashes, signed responses, or input records')
        answer[label] = dict(hashes=predicted, selectable_hashes=selected[label]['hashes'],
                             proof_sha256=actual['output'], inventory=actual['inventory'])
    return answer


def check_posting_bytes(origin, winner):
    archive = Path(winner['archive'])
    grain = winner['grain']
    fingerprint, count = sha256(), 0
    with closing(Common(origin, mapped=True, meter=False)) as old, \
         closing(_Sections(archive / 'data-index', (SHARED,), meter=False)) as new, \
         (archive / 'post-perfect').open('rb') as file:
        config = old.meta.config.copy()
        config[2] = grain
        require(new.config == config and new.tables.keys() == old.meta.tables.keys(), 'different source index sections')
        for name, (start, size, *formatting) in old.meta.tables.items():
            if name == 'perfect_starts':
                continue
            target, length, *encoding = new.tables[name]
            require(encoding == formatting and length == size and new.take(target, length) == old.meta.take(start, size),
                    'the native grain changed another source index section')
        for slot in range(old.names + 1):
            require(new.number('perfect_starts', slot) == count, 'wrong per-name original POST offset')
            length = old.meta.number('position_starts', slot + 1) - old.meta.number('position_starts', slot)
            for block in range(1, length // grain + 1):
                end = block * grain
                for height in range((block & -block).bit_length()):
                    width = grain << height
                    expected = old.post_root(slot, end - width, width)
                    require(file.read(32) == expected, 'actual regular POST word differs from the upstream native digest')
                    fingerprint.update(expected)
                    count += 1
        require(new.number('perfect_starts', old.names + 1) == count and not file.read(1), 'trailing regular POST words')
    return dict(words=count, sha256=fingerprint.hexdigest(), grain=grain)


def cached_best_words(case):
    folder = OUT / FULL[case] / 'matched-fixed'
    base = json.loads((folder / 'plan.json').read_bytes())
    winner = json.loads((folder / 'tuned-grains' / 'best.json').read_bytes())
    result = check_posting_bytes(Path(base['source_directory']), winner)
    save_report(folder / 'tuned-grains' / 'posting-bytes.json', result)
    return result


def refine_all(base, entries, grains, finalize):
    area = base.folder / 'tuned-grains'
    main = json.loads((area / 'best.json').read_bytes())
    feasible = [int(g) for g, row in main['all_grains'].items() if row['feasible']]
    require(not grains or set(grains) <= set(feasible), 'requested an infeasible regular grain')
    if not finalize:
        for grain in grains or feasible:
            p = variant(base, grain, entries[grain])
            current = restored(p)
            expected = main['upper'] if grain == main['grain'] else main['all_grains'][str(grain)]['upper']
            cost = mean(p, current)
            require(cost == Fraction(expected), 'original stored seed changed before exchange')
            dest = area / 'all-refined' / str(grain)
            best = dict(upper=str(cost), archive=str(p.destination), physical_bytes=physical_bytes(p.destination),
                        origin='first-stage stored placement')
            seeds = []
            # The first-stage winner has already been exchanged through this
            # exact routine. Other stored candidates still need the exchange.
            if grain != main['grain']:
                seeds.append(('stored', current))
            if grain == base.grain:
                # Refit the pure greedy seed as well as the independently
                # optimized standard-grain seed retained by the first stage.
                minimum = main['all_grains'][str(grain)]['minimum_bytes']
                pure, _ = fill(p, p.guard, minimum)
                if pure != current:
                    seeds.append(('pure-greedy', pure))
            trials = {}
            for name, seed in seeds:
                p.destination = dest / name / 'cut-tuned-grain'
                chosen, size, refinement = exchange(p, seed)
                cost = mean(p, chosen)
                trials[name] = dict(upper=str(cost), physical_bytes=size, swaps=refinement['swaps'])
                if cost < Fraction(best['upper']):
                    best = dict(upper=str(cost), archive=str(p.destination), physical_bytes=size, origin=name)
            best.update(grain=grain, mean=float(Fraction(best['upper'])), trials=trials,
                        first_stage_exchange=(grain == main['grain']))
            save_report(dest / 'result.json', best)
            print(base.case, 'refined grain', grain, best['mean'], 'selectable', base.reference['upper_mean'], flush=True)
        if grains:
            return

    candidates = {}
    for grain in feasible:
        candidate = json.loads((area / 'all-refined' / str(grain) / 'result.json').read_bytes())
        require(candidate['grain'] == grain and candidate['physical_bytes'] <= base.ceiling and
                (candidate['first_stage_exchange'] or candidate['trials']), 'unexchanged or oversized regular candidate')
        candidates[grain] = candidate
    winner = min(candidates.values(), key=lambda row: (Fraction(row['upper']), row['grain']))
    p = variant(base, winner['grain'], entries[winner['grain']])
    p.destination = Path(winner['archive'])
    chosen = restored(p)
    require(p.guard <= chosen and mean(p, chosen) == Fraction(winner['upper']) and
            physical_bytes(p.destination) == winner['physical_bytes'], 'final per-grain archive changed')
    checked = verify(p, chosen, Fraction(winner['upper']))
    post = check_posting_bytes(base.source, winner)
    report = dict(winner, case=base.case, ceiling=p.ceiling, slack=p.ceiling - winner['physical_bytes'],
                  guaranteed_raw_words=len(p.guard), first_stage_upper=main['upper'],
                  selectable_upper=base.reference['upper'], selectable_mean=base.reference['upper_mean'],
                  all_grains=candidates, verified=checked, posting_bytes=post)
    save_report(area / 'all-refined-best.json', report)
    print(base.case, 'verified best across refined grains', winner['grain'], winner['mean'], flush=True)


def run(case, phase, grains=()):
    if phase == 'words':
        print(case, cached_best_words(case), flush=True)
        return
    base = fixed_problem(case)
    lists, entries = grain_screen(base)
    seqs = source_sequences(base, lists)
    if phase in ('refine', 'finalize'):
        refine_all(base, entries, grains, phase == 'finalize')
        return
    area = base.folder / 'tuned-grains'
    best_file = area / 'best.json'
    if phase != 'verify':
        # Establish the true mandatory file overhead from a physical archive once.
        probe = copy(base)
        probe.destination = area / 'base' / 'cut-guard-only'
        guard_at_base = materialize(probe, probe.guard)
        results = {}
        best = None
        for grain, entry in entries.items():
            p = variant(base, grain, entry)
            minimum = guard_at_base + entry['common_bytes'] - entries[base.grain]['common_bytes']
            if minimum > p.ceiling:
                results[grain] = dict(minimum_bytes=minimum, feasible=False)
                continue
            write_regular(base, p.source, lists, seqs, grain, entry)
            require(materialize(p, p.guard) == minimum, 'changed private RAW guard or regular byte accounting')
            chosen, predicted = fill(p, p.guard, minimum)
            upper = mean(p, chosen)
            method = 'greedy with exact byte fill'
            if grain == base.grain:
                prior = restored(base)
                previous = mean(p, prior)
                if previous < upper:
                    chosen, upper = prior, previous
                    predicted = physical_bytes(base.destination)
                    method = 'previous regular exchange and byte fill'
            size = install(p, chosen, predicted=predicted)
            results[grain] = dict(minimum_bytes=minimum, feasible=True, post_words=entry['post_words'],
                                  raw_words=sum(u < len(p.plan.values) for u in chosen),
                                  map_words=sum(u >= len(p.plan.values) for u in chosen), physical_bytes=size,
                                  upper=str(upper), mean=float(upper), method=method)
            save_report(area / 'candidates.json', results)
            print(case, 'regular', grain, size, float(upper), 'selectable', base.reference['upper_mean'], flush=True)
            if best is None or upper < best[0]:
                best = upper, grain, chosen
        require(best is not None, 'no feasible native regular archive')
        upper, grain, chosen = best
        p = variant(base, grain, entries[grain])
        chosen, size, refinement = exchange(p, chosen)
        result = dict(case=case, grain=grain, ceiling=p.ceiling, physical_bytes=size, slack=p.ceiling-size,
                      guaranteed_raw_words=len(p.guard), greedy_or_fixed_best=str(upper),
                      upper=str(mean(p, chosen)), mean=float(mean(p, chosen)),
                      selectable_upper=base.reference['upper'], selectable_mean=base.reference['upper_mean'],
                      exchange=refinement, archive=str(p.destination), all_grains=results)
        save_report(best_file, result)
        print(case, 'best regular', grain, result['mean'], 'selectable', result['selectable_mean'], flush=True)
    if phase != 'place':
        result = json.loads(best_file.read_bytes())
        grain = result['grain']
        p = variant(base, grain, entries[grain])
        chosen = restored(p)
        require(physical_bytes(p.destination) == result['physical_bytes'] <= p.ceiling and p.guard <= chosen,
                'winning archive changed on disk')
        checked = verify(p, chosen, Fraction(result['upper']))
        save_report(area / 'verified.json', checked)
        cached_best_words(case)
        print(case, 'verified regular', grain, {name: row['hashes'] for name, row in checked.items()}, flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('case', choices=FULL)
    parser.add_argument('--core', type=int)
    parser.add_argument('--phase', choices=('both', 'place', 'verify', 'words', 'refine', 'finalize'), default='both')
    parser.add_argument('--grains', type=int, nargs='+', help='refine only the given grains before a separate finalize')
    args = parser.parse_args()
    if args.core is not None:
        os.sched_setaffinity(0, {args.core})
    if args.grains and args.phase != 'refine':
        parser.error('--grains applies to --phase refine')
    run(args.case, args.phase, args.grains)
