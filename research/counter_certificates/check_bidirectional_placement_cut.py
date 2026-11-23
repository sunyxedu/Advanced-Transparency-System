"""Enumerate both execution sets and both distinct authenticated value directions independently."""

from itertools import product
import json
from random import Random

from native_placement_cut import solve, solve_bidirectional


def account(dag, p, c, f, b, outside, requested, private, forced_p, forced_c, left, right):
    if not (set(forced_p) | set(private)) <= left or not set(forced_c) <= right or set(private) & right:
        return None
    needed_left, needed_right = set(requested), set(outside)
    for v in left:
        needed_left.update(dag[v])
    for v in right:
        needed_right.update(dag[v])
    into_c = needed_right - right
    into_p = needed_left - left
    fees = ([p[v] for v in left] + [c[v] for v in right] + [f[v] for v in into_c] + [b[v] for v in into_p])
    if None in fees:
        return None
    return sum(fees), frozenset(into_c), frozenset(into_p)


def instance(dag, p, c, f, b, out, needs, private, fp, fc):
    count = 0
    matching = 0
    for duplicate in (False, True):
        best = None
        for state in product(range(1, 4 if duplicate else 3), repeat=len(dag)):
            left = {i for i, x in enumerate(state) if x & 1}
            right = {i for i, x in enumerate(state) if x & 2}
            r = account(dag, p, c, f, b, out, needs, private, fp, fc, left, right)
            if r is not None and (best is None or r[0] < best):
                best = r[0]
            count += 1
        ans = solve_bidirectional(dag, p, c, f, b, outputs=out, producer_outputs=needs, private=private,
                                  force_prover=fp, force_receiver=fc, recompute=duplicate)
        if best is None:
            assert ans is None
        else:
            assert ans is not None and best == ans.cost
            assert (ans.cost, ans.sent, ans.received_by_prover) == account(dag, p, c, f, b, out, needs, private,
                                                                           fp, fc, ans.prover, ans.receiver)
        old = solve(dag, p, c, f, outputs=out, private=private, force_prover=fp, force_receiver=fc, recompute=duplicate)
        restricted = solve_bidirectional(dag, p, c, f, [None] * len(dag), outputs=out,
                                         private=private, force_prover=fp, force_receiver=fc, recompute=duplicate)
        assert restricted == old
        matching += 1
    return count, matching


def run():
    rng = Random(187145)
    count = same = 0
    for _ in range(500):
        n = rng.randrange(8)
        dag = [rng.choices(range(v), k=rng.randrange(4)) if v else [] for v in range(n)]
        def tariff():
            return [rng.choice((0, 1, 3, 8, None)) for _ in dag]
        def partial(odds):
            return [v for v in range(n) if not rng.randrange(odds)]
        a, b = instance(dag, tariff(), tariff(), tariff(), tariff(), partial(3), partial(4), partial(7), partial(8), partial(8))
        count += a
        same += b
    dag = [(), (), (0, 1), (2,), (3,), (4,)]
    p, c = [20, 0, 1, 100, 1, None], [0, None, 100, 1, 100, 1]
    f, b = [4, None, 1, 8, 1, None], [1, None, 2, 1, 2, None]
    old = solve(dag, p, c, f, outputs=(5,), private=(1,), recompute=True)
    new = solve_bidirectional(dag, p, c, f, b, outputs=(5,), private=(1,), recompute=True)
    assert old.cost == 124 and new.cost == 8 and new.sent == {2, 4} and new.received_by_prover == {0, 3}
    # One input is sufficient for arbitrarily many prover consumer nodes.
    fanout = [()] + [(0,)] * 100
    result = solve_bidirectional(fanout, [None] + [1] * 100, [0] + [None] * 100, [0] * 101, [5] * 101)
    assert result.cost == 105 and result.received_by_prover == {0}
    print(json.dumps(dict(assignments=count, ancestral_regressions=same, ancestor_cost=old.cost,
                          alternating_cost=new.cost, distinct_reverse_for_100_users=len(result.received_by_prover))))


if __name__ == "__main__":
    run()
