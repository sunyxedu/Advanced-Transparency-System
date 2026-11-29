"""Fit date-group and global split layouts to the identical uniform historical RFC point workload."""

import argparse
from fractions import Fraction
from hashlib import sha256
import json
import os
from pathlib import Path
from random import Random
from statistics import median

from bench_native_block_price import OUT as FIXED, all_positions, problem
from bench_native_point_cache_gain import FULL
from bench_splitmt_native_history import OUT as SPLIT, fill_level, trial
from calendar_split import CalendarSplit
from check_matched_vindex_pages import save_report
from check_vindex_lifetime_cache import RAW
from external_prefix_caps import encode
from joint_native_history_exchange import read_raw
from packed_digit_runs import require
from raw_native_fringe_store import write
from raw_rfc_lifetimes import perfect_address


OUT = Path('tmp/calendar-split-2026-11-29/real-history')
ARMS = ('global-boundary', 'calendar-basic', 'calendar-filled', 'global-filled')


def exact_witness_words(jobs, plan):
    depths = []
    for v, pair in enumerate(jobs.child):
        depths.append(0 if not pair else depths[pair[0]] + depths[pair[1]] + jobs.size[v])
    return sum(Fraction(depths[u], n) for u, n in zip(plan.root_ids, plan.dates, strict=True)) / len(plan.dates)


def point_panel(dates, requested, seed):
    rng = Random(seed)
    repeats = (requested + len(dates) - 1) // len(dates)
    tasks = [(e, rng.randrange(n), False) for e, n in enumerate(dates) for _ in range(repeats)]
    rng.shuffle(tasks)
    return tasks


def run(case, core, requested, rounds):
    require(requested > 0 and rounds > 0 and rounds % len(ARMS) == 0, 'use a positive balanced round count')
    os.sched_setaffinity(0, {core})
    dates, rows, tree, signed, _, plan, _, point, _, paid, _, _, _, _, scale, _ = problem(case, False, False)
    name = FULL[case]
    folder = OUT / name
    folder.mkdir(parents=True, exist_ok=True)
    ref = json.loads((SPLIT / name / 'comparison.json').read_bytes())
    tasks = point_panel(dates, requested, 794329)
    quota = len(read_raw(FIXED / case / 'unrestricted-bounds' / 'exchanged', plan, RAW / case))
    require(ref['signed_size'] == signed and ref['target_words'] == quota and ref['epochs'] == len(dates),
            'different signed source, historical calendar or comparison budget')
    split_width, global_seed, boundary = fill_level(plan, point, paid, quota)
    require(read_raw(SPLIT / name / 'best point boundary layer', plan, RAW / case) == boundary,
            'literal point boundary differs from the prior physical archive')
    config = CalendarSplit.build(dates, [1] * len(dates), quota)
    date_seed = {perfect_address(a + w, w.bit_length() - 1) for a, w in config.addresses} - paid
    require(all(0 <= u < plan.perfect_count for u in date_seed), 'date allocator produced a non-native word')
    eligible = range(plan.perfect_count)

    def supplement(seed):
        order, saved, _ = point.greedy(quota - len(seed), pinned=seed | paid, eligible=eligible)
        keep = seed | set(order)
        require(len(keep) == quota and point.cost(seed | paid) - point.cost(keep | paid) == sum(saved),
                'greedy fill changed the budget or its predicted total benefit')
        return keep

    placements = dict(zip(ARMS, (boundary, date_seed, supplement(date_seed), supplement(global_seed)), strict=True))
    targets = {arm: folder / arm for arm in ARMS}
    means, worst = {}, {}
    path_words = exact_witness_words(point, plan)
    for arm, selection in placements.items():
        dest = targets[arm]
        dest.mkdir(exist_ok=True)
        write(dest, plan, selection)
        require(read_raw(dest, plan, RAW / case) == selection, 'saved raw coordinates differ from selected addresses')
        total, maximum, e, ordinal = all_positions(point, selection | paid, plan)
        require(total == point.cost(selection | paid), 'full native recursion disagrees with the workload graph')
        mean = Fraction(total, scale)
        means[arm] = dict(words=len(selection), unused=quota - len(selection), exact_fresh_sha=str(mean),
                          mean_fresh_sha=float(mean), mean_sha_and_written_digests=float(mean + path_words),
                          aux_file_bytes=sum(f.stat().st_size for f in dest.iterdir() if f.is_file()))
        worst[arm] = dict(hashes=maximum, issued_size=dates[e], original_ordinal=ordinal)
    require(means['global-boundary']['mean_fresh_sha'] == ref['theory']['best point boundary layer']['uniform_point_mean'],
            'mean of the fully filled global boundary differs from independently persisted results')
    identical = [(a, b) for i, a in enumerate(ARMS) for b in ARMS[i + 1:] if placements[a] == placements[b]]
    data = dict(case=case, source_size=signed, issued=len(dates), original_records=plan.n, quota=quota,
                global_top_layer_width=split_width, global_top_words=len(global_seed),
                calendar_investment=list(config.investment), calendar_including_public=len(config.addresses),
                exact_output_words=str(path_words), mean_output_words=float(path_words), exact=means,
                worst_fresh_sha=worst, identical_layouts=identical, panel_tasks=len(tasks),
                samples_per_date=len(tasks) // len(dates), panel_seed=794329,
                panel_sha256=sha256(encode(tasks)).hexdigest(), rounds=rounds, core=core)
    save_report(folder / 'theory.json', data)
    print(case, 'exact population mean SHA', {arm: round(v['mean_fresh_sha'], 4) for arm, v in means.items()},
          'retained', {arm: v['words'] for arm, v in means.items()}, flush=True)

    # Each arm has every position once in a four-round block. Task order is
    # fixed before layout selection. These timings exclude independent verification.
    order_rng = Random(176391)
    trials = {arm: [] for arm in ARMS}
    order_log = []
    digest = None
    for _ in range(rounds // len(ARMS)):
        base = list(ARMS)
        order_rng.shuffle(base)
        for i in range(len(ARMS)):
            order = base[i:] + base[:i]
            order_log.append(order)
            for arm in order:
                result = trial(targets[arm], case, plan, dates, tasks, rows, tree)
                if digest is None:
                    digest = result['output']
                require(result['output'] == digest, 'an original cold RFC path changed between archives')
                trials[arm].append(result)
    for arm, runs in trials.items():
        require(len({(x['fresh_hashes'], x['record_bytes_read'], x['output']) for x in runs}) == 1,
                'same physical cache or same queries gave different original work')
    data.update(wire_sha256=digest, trial_order=order_log, trials=trials,
                median_cpu={arm: median(x['cpu_seconds'] for x in runs) for arm, runs in trials.items()},
                panel_fresh_sha={arm: v[0]['fresh_hashes'] for arm, v in trials.items()})
    save_report(folder / 'verified.json', data)
    print(case, 'verified', len(tasks), 'paths per arm and round, process CPU', data['median_cpu'], flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('case', choices=FULL)
    parser.add_argument('--core', type=int, required=True)
    parser.add_argument('--requests', type=int, default=1200)
    parser.add_argument('--rounds', type=int, default=4)
    args = parser.parse_args()
    run(args.case, args.core, args.requests, args.rounds)
