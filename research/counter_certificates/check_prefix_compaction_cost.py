"""Check exact prefix costs with an independent exhaustive suffix-stack search."""

from itertools import product
import json

from prefix_compaction_cost import evaluate, uniform_cost, uniform_schedule, weighted_optimum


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


def main():
    weighted = 0
    for n in range(8):
        for weights in product((1,5), repeat=n):
            for slots in range(1, n+2):
                cost, starts = weighted_optimum(weights, slots)
                assert evaluate(weights, starts, slots)[0] == all_stack_costs(weights, slots) == cost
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
    n = 1 << 20
    budgets = (1,4,10,20,21,42,400,1024,n)
    print(json.dumps(dict(exhaustive_weighted_cases=weighted, uniform_schedules=uniform, blocks=n,
                          optimum={s:uniform_cost(n,s) for s in budgets},
                          ordinary_binary_checks=n*(1+20//2)), indent=2))


if __name__ == "__main__":
    main()
