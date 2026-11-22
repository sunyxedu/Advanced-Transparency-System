"""Independently price complete schedules and check the vertex-cover reduction for byte deduplication."""

from itertools import combinations
import json
from random import Random

from check_scoped_page_contract import h, reject
from scoped_content_schedule import content_partition


def literal(rows, cuts):
    initial, incoming = {}, set()
    first = 0
    for end in cuts:
        seen = set()
        for row in rows[first:end]:
            for page, before, _ in row:
                initial.setdefault(page, before)
                if page not in seen:
                    seen.add(page)
                    incoming.add(before)
        first = end
    return len(incoming - set(initial.values()))


def vertex_cover(edges):
    vertices = sorted({v for edge in edges for v in edge})
    return next(k for k in range(len(vertices)+1)
                if any(all(set(subset).intersection(edge) for edge in edges) for subset in combinations(vertices,k)))


def gadget(edges):
    rows, cycles = [], []
    for i, (u,v) in enumerate(edges):
        if i:
            rows.append([])
            cycles.append(6)
        a, b, zero = 2*i, 2*i+1, h("zero")
        rows.extend([[(a,zero,h(u))], [(a,h(u),h(u)),(b,zero,h(v))], [(b,h(v),h(v))]])
        cycles.extend([4,2,4])
    return rows, cycles


def run():
    universe = list(combinations(range(4), 2))
    for mask in range(1 << len(universe)):
        edges = [edge for i,edge in enumerate(universe) if mask >> i & 1]
        rows, cycles = gadget(edges)
        plan = content_partition(rows, cycles, max_cycles=6, max_pages=2, max_groups=len(rows))
        assert plan.extra_contents == literal(rows, plan.cuts) == vertex_cover(edges)
    rng, cases = Random(53), 0
    for k in range(1, 10):
        for _ in range(6):
            rows, values = [], {}
            for i in range(k):
                row = []
                for page in range(4):
                    if rng.randrange(3):
                        before = values.get(page, h("initial"))
                        after = h(rng.randrange(5)) if rng.randrange(2) else before
                        row.append((page,before,after))
                        values[page] = after
                rows.append(row)
            cycles = [rng.randrange(1,6) for _ in rows]
            cap = max(cycles)+rng.randrange(1,8)
            pages = max(map(len,rows))+rng.randrange(2)
            feasible = []
            for mask in range(1 << (k-1)):
                cuts = tuple([i+1 for i in range(k-1) if mask >> i & 1]+[k])
                if all(sum(cycles[x:y]) <= cap and len({a for row in rows[x:y] for a,_,_ in row}) <= pages
                       for x,y in zip((0,*cuts),cuts)):
                    feasible.append((literal(rows,cuts),len(cuts)))
            for workers in range(1,k+1):
                scores = [x for x in feasible if x[1] <= workers]
                call = lambda: content_partition(rows,cycles,max_cycles=cap,max_pages=pages,max_groups=workers)
                if scores:
                    plan = call()
                    assert min(scores) == (plan.extra_contents,len(plan.cuts))
                    assert plan.extra_contents == literal(rows,plan.cuts)
                else:
                    reject(call)
                cases += 1
    return dict(vertex_cover_graphs=1 << len(universe), independent_schedule_cases=cases)


if __name__ == "__main__":
    print(json.dumps(run(),sort_keys=True))
