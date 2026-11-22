"""An exact exhaustive oracle for menus with overlapping original payloads."""

from itertools import product
from random import Random

from shared_window_closure import Option,exact


def cases():
    rng = Random(221128)
    trials = states = branching = 0
    for _ in range(1800):
        k,r = rng.randrange(1,6),rng.randrange(1,8)
        prices = {j:rng.randrange(20) for j in range(r)}
        menus = [[Option(rng.randrange(21),frozenset(j for j in prices if rng.randrange(3)==0),i)
                  for i in range(rng.randrange(1,5))] for _ in range(k)]
        def cost(selected):
            return sum(e.price for e in selected)+sum(prices[x] for x in set().union(*(e.objects for e in selected)))
        optimum = min(cost(p) for p in product(*menus))
        value,selected,metrics=exact(menus,prices)
        assert value == optimum == cost([m[i] for i,m in zip(selected,menus,strict=True)])
        trials += 1
        states += metrics["closures"]
        branching += bool(metrics["branches"])
    # Every edge can pay one of its two endpoint original bodies. A triangle needs two.
    graph = [[Option(0,frozenset({a}),0),Option(0,frozenset({b}),1)] for a,b in ((0,1),(1,2),(2,0))]
    assert exact(graph,{i:1 for i in range(3)})[0]==2
    return trials,states,branching


if __name__=="__main__":
    print(cases())
