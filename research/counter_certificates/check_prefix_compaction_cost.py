"""Check exact prefix costs with an independent exhaustive suffix-stack search."""

from itertools import product, repeat
import json
from random import Random

from prefix_compaction_cost import BalancedRentOrBuy, evaluate, iter_uniform_schedule, uniform_cost, uniform_schedule, weighted_optimum


def all_stack_costs(weights, slots):
    current = {(): 0}
    for weight in weights:
        following = {}
        for stack, old_cost in current.items():
            suffix = weight
            for keep in range(len(stack), -1, -1):
                if keep < slots:
                    after = stack[:keep]+(suffix,)
                    cost = old_cost+suffix
                    if after not in following or cost < following[after]:
                        following[after] = cost
                if keep:
                    suffix += stack[keep-1]
        current = following
    return min(current.values())


def recursive_phases(weights, slots, base=0):
    if not weights:
        return []
    total = weights[0]
    actions = [(base, total)]
    i = 1
    while i < len(weights):
        if slots == 1:
            total += weights[i]
            actions.append((base,total))
            i += 1
            continue
        rent = 0
        for start, cost in recursive_phases(weights[i:],slots-1,base+i):
            total += weights[i]
            i += 1
            rent += cost
            if rent >= (slots-1)*total:
                actions.append((base,total))
                break
            actions.append((start,cost))
    return actions


def main():
    weighted = 0
    for n in range(8):
        for weights in product((1,5), repeat=n):
            for slots in range(1, n+2):
                cost, starts = weighted_optimum(weights, slots)
                assert evaluate(weights, starts, slots)[0] == all_stack_costs(weights, slots) == cost
                online = BalancedRentOrBuy(slots)
                choices = [online.append(w) for w in weights]
                actual = sum(c for _,c in choices)
                assert evaluate(weights,[s for s,_ in choices],slots)[0] == actual <= slots*cost
                if len(set(weights)) <= 1:
                    assert cost == uniform_cost(n,slots)*(weights[0] if n else 1)
                weighted += 1
    uniform = 0
    for n in range(240):
        for slots in {*range(1,min(n+2,22)), max(1,n//2), max(1,n), n+1}:
            cost, peak = evaluate((1,)*n, uniform_schedule(n,slots), slots)
            assert cost == uniform_cost(n,slots) and peak <= slots
            uniform += 1
    for n in (1,9,10**9,2**70):
        assert uniform_cost(n,1) == n*(n+1)//2
        assert uniform_cost(n,n) == n
    assert uniform_cost(3,2) == 4 and uniform_cost(4,2) == 6
    assert evaluate((1,)*4, (0,1,1,1), 2)[0] == 7
    rng = Random(125)
    for _ in range(400):
        weights = [1 << rng.randrange(11) for _ in range(rng.randrange(1,35))]
        slots = rng.randrange(1,7)
        online = BalancedRentOrBuy(slots)
        actions = [online.append(w) for w in weights]
        assert actions == recursive_phases(weights,slots)
        total = evaluate(weights,[s for s,_ in actions],slots)[0]
        opt, _ = weighted_optimum(weights,slots)
        assert total == sum(c for _,c in actions) <= slots*opt
    n = 1 << 20
    budgets = (1,4,10,20,21,42,400,1024,n)
    work, max_headers = evaluate(repeat(1,n),iter_uniform_schedule(n,20),20)
    assert work == uniform_cost(n,20)
    print(json.dumps(dict(exhaustive_weighted_cases=weighted, uniform_schedules=uniform,
                          online_reference_cases=400, blocks=n,
                          optimum={s:uniform_cost(n,s) for s in budgets},
                          streamed_checks=work, streamed_peak_headers=max_headers,
                          ordinary_binary_checks=n*(1+20//2)), indent=2))


if __name__ == "__main__":
    main()
