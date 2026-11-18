"""Cheapest cold prefix covers from additive offers on already authenticated intervals."""

from dataclasses import dataclass
from math import inf

from packed_digit_runs import require


@dataclass(frozen=True)
class Use:
    certified_start: int
    covered_start: int
    end: int
    price: int


class PrefixCovers:
    """Consume offers in right-endpoint order. One certificate may cover only part of its run."""

    def __init__(self):
        self.cost = [0]
        self.last = [None]
        self.stack = [0]
        self.parent = [0]
        self.weight = [1]
        self.minimum = [0]

    def _find(self, i):
        while self.parent[i] != i:
            self.parent[i] = self.parent[self.parent[i]]
            i = self.parent[i]
        return i

    def append(self, offers):
        """Each (start, price) covers [start, end) where end is the new prefix size."""
        end = len(self.cost)
        best, chosen = inf, None
        for start, price in offers:
            require(type(start) is int and 0 <= start < end and type(price) is int and price >= 0,
                    'invalid interval offer')
            prev = self.minimum[self._find(start)]
            if self.cost[prev] == inf:
                continue
            candidate = self.cost[prev] + price
            if candidate < best:
                best, chosen = candidate, Use(start, prev, end, price)
        self.cost.append(best)
        self.last.append(chosen)
        self.parent.append(end)
        self.weight.append(1)
        self.minimum.append(end)
        root = end
        # Each class contains the starts whose suffix has the same cheapest prefix.
        # Merge classes whose minimum prefix cost is attained again or improved at end.
        while self.stack and self.cost[self.stack[-1]] >= best:
            other = self._find(self.stack.pop())
            if self.weight[root] < self.weight[other]:
                root, other = other, root
            self.parent[other] = root
            self.weight[root] += self.weight[other]
        self.minimum[root] = end
        self.stack.append(end)
        return best

    def cover(self, end):
        require(type(end) is int and 0 <= end < len(self.cost) and self.cost[end] != inf,
                'no complete cover of this prefix')
        result = []
        while end:
            use = self.last[end]
            result.append(use)
            end = use.covered_start
        return tuple(reversed(result))
