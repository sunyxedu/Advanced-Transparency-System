"""Compare shared value min-cut placements with every assignment, including legal receiver recomputation."""

from itertools import product
import json
from random import Random
from time import perf_counter

from native_placement_cut import solve


def evaluate(inputs, p, r, t, outputs, private, fp, fr, producer, receiver):
    operations = set(range(len(inputs)))
    if (producer | receiver != operations or not (set(private) | set(fp)) <= producer
            or set(private) & receiver or not set(fr) <= receiver):
        return None
    if any(any(u not in producer for u in inputs[v]) for v in producer):
        return None
    required = set(outputs)
    for v in receiver:
        required.update(inputs[v])
    sent = required - receiver
    if not sent <= producer:
        return None
    charges = ([(p[v], 0) for v in producer] + [(r[v], 1) for v in receiver] + [(t[v], 2) for v in sent])
    if any(cost is None for cost, _ in charges):
        return None
    return sum(cost for cost, _ in charges), frozenset(sent)


def instance(inputs, p, r, t, outputs=(), private=(), fp=(), fr=()):
    tested = 0
    for recompute in (False, True):
        opt = None
        for states in product((1, 2, 3) if recompute else (1, 2), repeat=len(inputs)):
            producer = {i for i, flag in enumerate(states) if flag & 1}
            receiver = {i for i, flag in enumerate(states) if flag & 2}
            result = evaluate(inputs, p, r, t, outputs, private, fp, fr, producer, receiver)
            if result is not None and (opt is None or result[0] < opt):
                opt = result[0]
            tested += 1
        plan = solve(inputs, p, r, t, outputs=outputs, private=private, force_prover=fp, force_receiver=fr,
                     recompute=recompute)
        if opt is None:
            assert plan is None
        else:
            assert plan is not None and plan.cost == opt
            assert recompute or not (plan.prover & plan.receiver)
            assert evaluate(inputs, p, r, t, outputs, private, fp, fr, plan.prover, plan.receiver) == (opt, plan.sent)
    return tested


def run():
    started = perf_counter()
    rng = Random(99145)
    instances = cases = 0
    for n in range(5):
        possible = [(i, j) for j in range(n) for i in range(j)]
        for mask in range(1 << len(possible)):
            edges = [[] for _ in range(n)]
            for b, (v, w) in enumerate(possible):
                if mask >> b & 1:
                    edges[w].append(v)
            for _ in range(3):
                def charges():
                    return [rng.choice((0, 1, 2, 4, 7, None)) for _ in range(n)]
                def forced(prob):
                    return [i for i in range(n) if not rng.randrange(prob)]
                cases += instance(edges, charges(), charges(), charges(), forced(3), forced(8), forced(8), forced(8))
                instances += 1
    for _ in range(180):
        n = rng.randint(3, 8)
        inputs = [(rng.choices(range(v), k=rng.randint(0, 4)) if v else []) for v in range(n)]
        costs = [[rng.randrange(12) for _ in range(n)] for _ in range(3)]
        cases += instance(inputs, *costs, outputs=(n - 1,), private=(0,))
        instances += 1
    dag = [(), (), (0,), (1, 2), (2, 3)]
    p, r, t = [0, 0, 1, 1, None], [0, None, 1, None, 1], [0, None, 10, 1, 50]
    opt = [solve(dag, p, r, t, outputs=(4,), private=(1,), recompute=mode) for mode in (False, True)]
    assert [a.cost for a in opt] == [14, 5] and 2 in opt[1].prover & opt[1].receiver
    # Even with 50 consumers, the private value crosses once. Forbidding disclosure changes feasibility.
    star = [()] + [(0, 0)] * 50
    cp, cr, ct = [1] + [None] * 50, [None] + [0] * 50, [37] + [0] * 50
    assert solve(star, cp, cr, ct, force_receiver=range(1, 51)).cost == 38
    assert solve(star, cp, cr, [None, *ct[1:]], force_receiver=range(1, 51)) is None
    big = 1 << 100
    assert solve([(), (0,)], [big, 0], [0, big], [big, big], outputs=(1,), private=(0,)).cost == 2 * big
    assert solve([(), (0,)], [big, 1], [0, big + 2], [big + 3, big], outputs=(1,), private=(0,)).cost == 2 * big + 1
    return dict(graph_role_instances=instances, enumerated_placements=cases, exclusive=opt[0].cost,
                with_recomputation=opt[1].cost, repeated_dependency_fanout=50, seconds=perf_counter() - started)


if __name__ == "__main__":
    print(json.dumps(run()))
