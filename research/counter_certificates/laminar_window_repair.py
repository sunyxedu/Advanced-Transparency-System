"""Compute the minimum worst-case broadcast for laminar noisy demand windows over a large field."""

from dataclasses import dataclass
from math import comb


@dataclass(frozen=True, order=True)
class Demand:
    lo: int
    hi: int
    erasures: int = 0
    errors: int = 0

    def __post_init__(self):
        if any(type(v) is not int or v < 0 for v in (self.lo, self.hi, self.erasures, self.errors)):
            raise ValueError('endpoints and noise budgets must be nonnegative integers')
        if self.lo > self.hi:
            raise ValueError('reversed interval')

    @property
    def interval(self):
        return self.lo, self.hi

    @property
    def radius(self):
        return min(self.hi - self.lo, self.erasures + 2 * self.errors)


def _merge_costs(previous, child, limit):
    """Convolve exact counts, retaining the number taken from the last child."""
    width = min(limit, len(previous) + len(child) - 2)
    costs = []
    choices = []
    for count in range(width + 1):
        least = max(0, count - len(previous) + 1)
        most = min(count, len(child) - 1)
        cost, take = min((previous[count - i] + child[i], i) for i in range(least, most + 1))
        costs.append(cost)
        choices.append(take)
    return costs, choices


class Plan:
    def __init__(self, size, demands):
        if type(size) is not int or size < 0:
            raise ValueError('invalid source size')
        self.size = size
        self.demands = frozenset(demands)
        self.radii = {}
        for d in self.demands:
            if not isinstance(d, Demand) or d.hi > size:
                raise ValueError('demand outside source')
            if d.lo < d.hi:
                self.radii[d.interval] = max(self.radii.get(d.interval, 0), d.radius)
        self.order = tuple(sorted(self.radii, key=lambda v: (v[0], -v[1])))
        self.children = {v: [] for v in self.order}
        self.roots = []
        stack = []
        limits = {}
        for v in self.order:
            lo, hi = v
            while stack and lo >= stack[-1][1]:
                stack.pop()
            if stack and hi > stack[-1][1]:
                raise ValueError('crossing windows')
            (self.children[stack[-1]] if stack else self.roots).append(v)
            inherited = limits[stack[-1]] if stack else 0
            limits[v] = min(hi - lo, max(inherited, self.radii[v]))
            stack.append(v)

        self.installed = {}
        self._back = {}
        self._target = {}
        profile = {}
        for v in reversed(self.order):
            children = self.children[v]
            free = v[1] - v[0] - sum(hi - lo for lo, hi in children)
            limit = limits[v]
            # Free positions activate no descendant check. Child profiles include
            # the check charge at that child whenever its selected count is positive.
            costs = [0] * (min(free, limit) + 1)
            choices = []
            for child in children:
                costs, back = _merge_costs(costs, profile.pop(child), limit)
                choices.append(back)
            radius = self.radii[v]
            target = max(range(radius + 1), key=lambda k: k - costs[k])
            extra = target - costs[target]
            self.installed[v] = extra
            self._target[v] = target
            self._back[v] = choices
            profile[v] = [0] + [cost + extra for cost in costs[1:]]
        self.total = sum(self.installed.values())

    def clique(self):
        """Source coordinates whose freely varying symbols give a nonlinear converse."""
        selected = []
        pending = [(v, 0) for v in self.roots]
        while pending:
            v, chosen = pending.pop()
            # A child disjoint from its ancestor's witness starts an independent clique.
            count = chosen or self._target[v]
            for child, choice in zip(reversed(self.children[v]), reversed(self._back[v])):
                take = choice[count]
                pending.append((child, take))
                count -= take
            cursor = v[0]
            for lo, hi in self.children[v]:
                take = min(count, lo - cursor)
                selected.extend(range(cursor, cursor + take))
                count -= take
                cursor = hi
            selected.extend(range(cursor, cursor + count))
        return tuple(sorted(selected))

    def field_bounds(self):
        """Sufficient individual-degree threshold and uniform-sampling failure numerator."""
        events = {}
        total_degree = 0
        for (lo, hi), d in self.radii.items():
            if d:
                weight = comb(hi - lo - 1, d - 1)
                events[lo] = events.get(lo, 0) + weight
                events[hi] = events.get(hi, 0) - weight
                total_degree += d * comb(hi - lo, d)
        maximum = active = 0
        for pos in sorted(events):
            active += events[pos]
            maximum = max(maximum, active)
        return maximum, total_degree
