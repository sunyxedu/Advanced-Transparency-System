"""Recover historical Merkle labels by simulating only genuine single-key paths."""

from collections import deque

from native_parent_words import factor
from packed_digit_runs import require


class Paths:
    def __init__(self, pairs, roots):
        self.pairs = tuple(pairs)
        self.j = len(pairs)
        self.roots = frozenset(v for v in roots if 0 <= v < self.j)
        self.parents = [[] for _ in pairs]
        self.height = [0] * (self.j + 1)
        self.mass = [1] * (self.j + 1)
        self.members = set()
        normalized = []
        for p, (a, b) in enumerate(pairs):
            require(a > p and b > p and a != b, 'expected topologically ordered distinct native children')
            for x in (a, b):
                if x < self.j:
                    self.parents[x].append(p)
                    if x not in self.roots:
                        self.members.add(x)
            normalized.append(tuple(x if x in self.members else self.j for x in (a, b)))
        for p in reversed(range(self.j)):
            a, b = (min(x, self.j) for x in pairs[p])
            self.height[p] = 1 + max(self.height[a], self.height[b])
            self.mass[p] = self.mass[a] + self.mass[b]
        require(all(incoming or v in self.roots for v, incoming in enumerate(self.parents)),
                'proper version unreachable from any issued root')
        self.reps = factor(normalized, self.j)
        self.floating = {}
        for v in sorted(self.members):
            rep = self.reps[v]
            if rep != self.j:
                self.floating.setdefault(rep, []).append(v)


class Disclosure:
    """Each recorded step reveals a true peer on some published root-to-leaf path."""

    def __init__(self, paths, *, bottom_up=False):
        self.paths = paths
        j = paths.j
        self.bottom_up = bottom_up
        self.known = bytearray(j)
        self.down = [None] * j
        self.up = [None] * j
        self.seeds = []
        self.steps = []
        self.queue = deque()
        self.pending = bytearray(j)
        for p in paths.roots:
            self.known[p] = 1
            self.up[p] = p
        for p in reversed(range(j)):
            self._queue(p)
        self.drain()

    def _queue(self, p):
        if not self.pending[p]:
            self.pending[p] = 1
            self.queue.append(p)

    def _learn(self, x):
        self.known[x] = 1
        self._queue(x)

    def seed(self, x):
        require(x in self.paths.members and not self.known[x], 'redundant native disclosure seed')
        self.seeds.append(x)
        self._learn(x)
        self.drain()

    def supply(self, nodes):
        for x in nodes:
            require(x in self.paths.members, 'nonprivate native disclosure seed')
            if not self.known[x]:
                self.seeds.append(x)
                self._learn(x)
        self.drain()

    def drain(self):
        g = self.paths
        while self.queue:
            p = self.queue.popleft()
            self.pending[p] = 0
            a, b = g.pairs[p]
            upper = self.up[p] is not None
            for x, peer in ((a, b), (b, a)):
                ready = x >= g.j or self.down[x] is not None
                if ready and self.down[p] is None and self.known[p]:
                    self.down[p] = x
                    for parent in g.parents[p]:
                        self._queue(parent)
                if ready and (upper or self.bottom_up) and peer < g.j and not self.known[peer]:
                    self.steps.append((p, x, peer))
                    self._learn(peer)
                if upper and self.known[p] and x < g.j and self.up[x] is None:
                    self.up[x] = p
                    self._queue(x)

    def witness(self, p, x):
        """Return the query spine below p and, in the arbitrary-order case, above p."""
        lower = [x]
        while x < self.paths.j:
            x = self.down[x]
            require(x is not None, 'unavailable original downward path')
            lower.append(x)
        upper = [p]
        if not self.bottom_up:
            while p not in self.paths.roots:
                p = self.up[p]
                require(p is not None, 'unavailable original issuing root')
                upper.append(p)
        return upper[::-1] + lower

    def finish(self, order):
        """One seed per unanchored component is necessary for this incidence code."""
        g = self.paths
        for rep, nodes in g.floating.items():
            x = min(nodes, key=order)
            self.seed(x)
        remaining = sorted((x for x in g.members if not self.known[x]), key=order)
        for x in remaining:
            if not self.known[x]:
                self.seed(x)
        require(len(self.steps) + len(self.seeds) == len(g.members), 'incomplete disclosure of native versions')
        return self

    def chronological(self, epochs):
        """Supply a first-pair seed only while both children actually remain unknown."""
        g = self.paths
        births = [None] * g.j
        for t, parents in enumerate(epochs):
            for p in parents:
                require(births[p] is None, 'native parent occurred twice in birth schedule')
                births[p] = t
        require(all(t is not None for t in births), 'missing immutable parent birth')
        def order(v):
            return births[v], g.mass[v], v
        for nodes in g.floating.values():
            self.seed(min(nodes, key=order))
        for parents in epochs:
            for p in parents:
                a, b = g.pairs[p]
                if max(a, b) < g.j and not self.known[a] and not self.known[b]:
                    self.seed(min((a,b), key=order))
        require(len(self.steps) + len(self.seeds) == len(g.members), 'historical seed schedule is incomplete')
        return self
