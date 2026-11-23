"""Approximate the optimal laminar broadcast row count in time polynomial in encoded input length and 1/epsilon."""

from fractions import Fraction

from laminar_window_repair import Demand, Plan, _merge_costs


class RoundedPlan:
    def __init__(self, size, demands, epsilon):
        if not isinstance(epsilon, (int, Fraction)) or not 0 < epsilon <= 1:
            raise ValueError('use a positive exact tolerance at most one')
        demands = tuple(demands)
        if any(not isinstance(d, Demand) for d in demands):
            raise ValueError('expected noisy interval demands')
        # Build just the containment forest, with no numeric-radius array allocation.
        forest = Plan(size, [Demand(d.lo, d.hi) for d in demands])
        self.size = size
        self.demands = frozenset(demands)
        self.order = forest.order
        radii = dict.fromkeys(forest.order, 0)
        for d in demands:
            if d.lo < d.hi:
                radii[d.interval] = max(radii[d.interval], d.radius)
        self.radii = radii

        private = {}
        antichain = {}
        for v in reversed(forest.order):
            children = forest.children[v]
            private[v] = v[1] - v[0] - sum(hi-lo for lo, hi in children)
            antichain[v] = max(radii[v], sum(antichain[w] for w in children))
        lower = sum(antichain[v] for v in forest.roots)
        atoms = sum(n > 0 for n in private.values())
        self.scale = 1 + int(Fraction(epsilon) * lower / max(1, atoms))
        k = self.scale
        cap = max(radii.values(), default=0) // k
        self.maximum_dp_count = cap
        profiles = {}
        scaled_rows = {}
        for v in reversed(forest.order):
            costs = [0] * (1 + min(private[v] // k, cap))
            for child in forest.children[v]:
                costs, _ = _merge_costs(costs, profiles.pop(child), cap)
            local = min(len(costs)-1, radii[v] // k)
            extra = max(i - costs[i] for i in range(local+1))
            scaled_rows[v] = extra
            profiles[v] = [0] + [extra+c for c in costs[1:]]

        self.lower = max(lower, k * sum(scaled_rows.values()))
        self.installed = {v: k * scaled_rows[v] + min(private[v], k-1) for v in forest.order}
        # Independent codes are also feasible, including at zero-radius leaves.
        if sum(radii.values()) < sum(self.installed.values()):
            self.installed = radii
        self.total = sum(self.installed.values())
