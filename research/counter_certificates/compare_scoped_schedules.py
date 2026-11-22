"""Compare exact content and version optima on a real release with the same worker limits."""

import argparse
import json
from pathlib import Path

from check_scoped_content_schedule import literal
from scoped_content_schedule import content_partition
from scoped_parallel_partition import partition


def balanced(cycles, budget):
    cuts = []
    total = 0
    for i, amount in enumerate(cycles):
        if i and total + amount > budget:
            cuts.append(i)
            total = 0
        total += amount
    return (*cuts, len(cycles))


def budgets(rows, cycles, workers):
    lo, hi = max(cycles), sum(cycles)
    while lo < hi:
        middle = (lo+hi)//2
        if len(balanced(cycles, middle)) <= workers:
            hi = middle
        else:
            lo = middle + 1
    cuts = balanced(cycles, lo)
    page_limit = max(len({page for row in rows[x:y] for page, _, _ in row})
                     for x,y in zip((0,*cuts),cuts))
    return lo + lo//20, page_limit, cuts


def run(service, traces, workers):
    results = {}
    for folder in sorted(service.iterdir()):
        if not (folder / "leaf-rows.jsonl").is_file():
            continue
        role, index = folder.name.split("-")
        frame = traces / (("boot-" + service.name + "-trace") if role == "source"
                          else ("portable-dir-" + service.name)) / index
        counts = json.loads((frame / "segments.json").read_bytes())
        cycles = [row["cycles"] + row["paging"] for row in counts]
        with (folder / "leaf-rows.jsonl").open() as file:
            rows = [[(i,bytes.fromhex(a),bytes.fromhex(b)) for i,a,b in json.loads(line)] for line in file]
        assert len(cycles) == len(rows)
        nworkers = min(workers, len(rows))
        budget, pages, greedy = budgets(rows, cycles, nworkers)
        limits = dict(max_cycles=budget, max_pages=pages, max_groups=nworkers)
        version = partition(rows, cycles, **limits)
        content = content_partition(rows, cycles, **limits)
        assert content.extra_contents == literal(rows,content.cuts) <= literal(rows,version.cuts)
        results[folder.name] = dict(**limits, segments=len(rows), greedy_cuts=greedy, version_cuts=version.cuts,
                                    content_cuts=content.cuts, initial_contents=content.initial_contents,
                                    greedy_extra=literal(rows,greedy), version_extra=literal(rows,version.cuts),
                                    content_extra=content.extra_contents, distinct_versions=version.paid_bytes//1024,
                                    disconnected_contents=content.disjoint_colors, search_states=content.states_examined)
    assert results
    return results


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("service", type=Path)
    ap.add_argument("traces", type=Path)
    ap.add_argument("--workers", type=int, default=4)
    args = ap.parse_args()
    print(json.dumps(run(args.service,args.traces,args.workers), sort_keys=True))
