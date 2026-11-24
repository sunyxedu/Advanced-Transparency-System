"""Route historical Patricia sibling queries through authentic joins at arbitrary dates."""

from collections import deque

from native_parent_words import factor
from packed_digit_runs import require


class Components:
    def __init__(self, pairs, roots):
        self.j = j = len(pairs)
        self.pairs = pairs
        self.public = frozenset(r for r in roots if 0 <= r < j)
        # A primitive paired with a proper child creates a demand, not a relation.
        edges = [(a, b) for a, b in pairs if max(a, b) < j]
        edges.extend((p, j) for p in self.public)
        self.group = factor(edges, j)
        self.groups = set(self.group)
        self.adj = {g: [] for g in self.groups}
        self.demands = set()
        for v, (a, b) in enumerate(pairs):
            require(a > v and b > v and a != b, 'invalid immutable native child IDs')
            children = [u for u in (a, b) if u < j]
            source = self.group[children[0]] if children else j
            if len(children) == 2:
                require(self.group[children[1]] == source, 'proper siblings in distinct components')
            if len(children) == 1 and source != j:
                self.demands.add(source)
            target = self.group[v]
            if target != source and target != j:
                self.adj[source].append((target, v))
        self.relative_words = sum(v not in self.public and self.group[v] != v for v in range(j))
        self.order, self.distance, self.via = self.routes(())

    def predecessor(self, v):
        a, b = self.pairs[v]
        return self.group[min(a, b, self.j)]

    def routes(self, anchors):
        seeds = [self.j, *sorted(anchors)]
        require(len(set(seeds)) == len(seeds) and set(seeds) <= self.groups, 'invalid component anchors')
        distance = {g: 0 for g in seeds}
        via = {}
        queue = deque(seeds)
        order = []
        while queue:
            source = queue.popleft()
            order.append(source)
            for target, v in self.adj[source]:
                if target not in distance:
                    distance[target] = distance[source] + 1
                    via[target] = v
                    queue.append(target)
        require(len(distance) == len(self.groups), 'native sibling component lacks primitive origin')
        return order, distance, via

    def cover(self, budget):
        """Minimum number of anchors on this fixed directed shortest-path tree."""
        require(type(budget) is int and budget >= 0, 'invalid extra native hash budget')
        far = {g: 0 for g in self.demands}
        anchors = set()
        for g in reversed(self.order):
            if g == self.j or g not in far:
                continue
            if far[g] == budget:
                anchors.add(g)
            else:
                parent = self.predecessor(self.via[g])
                far[parent] = max(far.get(parent, -1), far[g] + 1)
        _, distance, via = self.routes(anchors)
        require(all(distance[g] <= budget for g in self.demands), 'historical side exceeds its hash budget')
        return anchors, distance, via
