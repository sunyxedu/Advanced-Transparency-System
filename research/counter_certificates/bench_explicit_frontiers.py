"""Compare literal, dense and sparse explicit raw demand on identical synthetic request streams."""

import argparse
import gc
import json
import os
from pathlib import Path
import platform
from random import Random
from statistics import median
from time import process_time
from types import SimpleNamespace

from ct_cold_disclosure import visit
from native_consistency_cache import coded
from native_explicit_frontiers import compile_explicit_frontiers
from native_sparse_frontiers import compile_sparse_frontiers
from raw_rfc_lifetimes import RawPlan, perfect_address
from rfc_catalog_query import consistency_path, inclusion_path


OUT = Path(__file__).resolve().parents[2] / 'tmp/explicit-native-frontiers-2026-11-29/three-methods.json'


def literal(plan, batches, consistency, points):
    direct = [0] * len(plan.values)
    returned = [0] * plan.n
    nonempty = joins = consistency_operands = point_operands = 0
    for issue, positions, weight in batches:
        if not positions:
            continue
        nonempty += weight

        def hidden(start, width):
            direct[coded(plan, issue, start, width)] += weight

        def expose(position):
            direct[perfect_address(position + 1, 0)] += weight
            returned[position] += weight

        def join(_left, _right):
            nonlocal joins
            joins += weight

        visit(plan.dates[issue], [(p, p + 1) for p in positions], hidden, expose, join)
    for old, issue, weight in consistency:
        cut = SimpleNamespace(n=plan.dates[issue], subroot=lambda a, w: coded(plan, issue, a, w))
        proof = consistency_path(cut, old)
        for i in proof:
            direct[i] += weight
        consistency_operands += weight * len(proof)
    for issue, position, weight in points:
        cut = SimpleNamespace(n=plan.dates[issue], subroot=lambda a, w: coded(plan, issue, a, w))
        proof = inclusion_path(cut, position)
        for i in proof:
            direct[i] += weight
        point_operands += weight * len(proof)
    return direct, dict(returned=returned, nonempty=nonempty, fixed_outer=joins,
                        consistency_operands=consistency_operands, point_operands=point_operands)


def expand(plan, sparse):
    entries, stats = sparse
    direct = [0] * len(plan.values)
    returned = [0] * plan.n
    for i, value in entries.items():
        direct[i] = value
    for i, value in stats['returned'].items():
        returned[i] = value
    return direct, dict(stats, returned=returned)


def schedule(rng, dates, size, *, dense=False):
    batches, consistency, points = [], [], []
    for i in range(size):
        issue = rng.randrange(len(dates))
        n = dates[issue]
        weight = 1 + i % 7
        if dense:
            positions = range((i // 2) % 2, n, 1 + i % 2)
        else:
            positions = tuple(sorted(rng.sample(range(n), 1 + i % 3)))
        batches.append((issue, positions, weight))
        consistency.append((rng.randrange(n + 1), issue, weight))
        points.append((issue, rng.randrange(n), weight))
    return batches, consistency, points


def measure(plan, jobs, rounds):
    batches, consistency, points = jobs
    unit_jobs = ([(x, y, 1) for x, y, _ in stream] for stream in jobs)
    fields = sum(literal(plan, *unit_jobs)[0])
    sparse_result = compile_sparse_frontiers(plan, batches, consistency, points=points)
    expected = literal(plan, batches, consistency, points)
    assert expand(plan, sparse_result) == expected == compile_explicit_frontiers(plan, batches, consistency, points=points)
    methods = {'literal': lambda: literal(plan, batches, consistency, points),
               'dense': lambda: compile_explicit_frontiers(plan, batches, consistency, points=points),
               'sparse': lambda: compile_sparse_frontiers(plan, batches, consistency, points=points),
               'expand_only': lambda: expand(plan, sparse_result)}
    timings = {name: [] for name in methods}
    names = tuple(methods)
    for trial in range(rounds):
        start = trial % len(names)
        for name in names[start:] + names[:start]:
            gc.collect()
            begin = process_time()
            result = methods[name]()
            timings[name].append(process_time() - begin)
            del result
    return dict(jobs_each=len(batches), listed_positions=sum(len(p) for _, p, _ in batches),
                literal_fields=fields, occupied=len(sparse_result[0]), returned_positions=len(sparse_result[1]['returned']),
                median_cpu={name: median(seq) for name, seq in timings.items()}, cpu_s=timings)


def run(rounds, output, core, crossover):
    if core is not None:
        os.sched_setaffinity(0, {core})
    n = 8191
    rng = Random(38741)
    dates = sorted({n, *rng.sample(range(n // 2, n), 31)})
    plan = RawPlan([str(i % 17).encode() for i in range(n)], dates)
    small = schedule(rng, dates, 64)
    large = schedule(rng, dates, 12000)
    dense = schedule(rng, dates, 40, dense=True)
    workloads = {'sparse-small': small, 'sparse': large, 'dense': dense}
    if crossover:
        for size in (32, 64, 80, 96, 128, 192, 256, 512):
            workloads['prefix-' + str(size)] = tuple(stream[:size] for stream in large)
    results = {}
    for name, jobs in workloads.items():
        results[name] = result = measure(plan, jobs, rounds)
        print(name, result['literal_fields'], result['median_cpu'], flush=True)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(dict(N=n, E=len(dates), H=len(plan.values), rounds=rounds,
                                      core=core, python=platform.python_version(), results=results), indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--rounds', type=int, default=5)
    parser.add_argument('--out', type=Path, default=OUT)
    parser.add_argument('--core', type=int)
    parser.add_argument('--crossover', action='store_true')
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error('positive --rounds required')
    run(args.rounds, args.out, args.core, args.crossover)
