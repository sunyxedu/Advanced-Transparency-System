"""Price a cache shared by actual Merkle digests across every historical source release."""

from collections import Counter, defaultdict
from copy import copy
from heapq import heappop, heappush

from rank_page_cover import split_size
from snapshot_hash_archive import Versions


class Terms:
    def __init__(self, archive):
        records = {}
        frequencies = Counter()
        levels = defaultdict(set)
        for pid, log in enumerate(archive.samples):
            level = archive.pages[pid].level
            for epoch, cells in zip(log.dates, log.values, strict=True):
                for (a, n), (width, digest) in cells.items():
                    if width < 2:
                        continue
                    frequencies[digest] += 1
                    levels[level].add(digest)
                    if n > 1:
                        records.setdefault(digest, (width, pid, epoch, a, n))
        ordered = sorted(records, key=lambda h: (records[h][0], h))
        self.ids = {digest: i for i, digest in enumerate(ordered, 1)}
        self.digests = [None, *ordered]
        self.children = [(0, 0)]
        self.sizes = [1]
        self.parents = [[] for _ in self.digests]
        self.frequency = [0, *(frequencies[d] for d in ordered)]
        self.levels = {h: {self.ids[d] for d in group} for h, group in levels.items()}
        for i, digest in enumerate(ordered, 1):
            size, pid, epoch, start, n = records[digest]
            snap = archive.snapshot(epoch)
            m = split_size(n)
            def child(a, k):
                count, value = snap.summary(pid, a, k)
                return 0 if count == 1 else self.ids[value]
            left, right = child(start, m), child(start + m, n - m)
            assert max(left, right) < i and self.sizes[left] + self.sizes[right] == size
            self.children.append((left, right))
            self.sizes.append(size)
            for c in {left, right} - {0}:
                self.parents[c].append(i)
        self.roots = [self.ids.get(h.digest, 0) for h in archive.heads]
        self.nonempty = [i for i,h in enumerate(archive.heads) if h.count]

    def selected(self, levels):
        return set().union(*(self.levels.get(h, set()) for h in levels))

    def evaluate(self, saved):
        fresh = [0]
        worst = [0]
        total = [0]
        for t, (a, b) in enumerate(self.children[1:], 1):
            fresh.append(0 if t in saved else 1 + fresh[a] + fresh[b])
            worst.append(max(worst[a] + fresh[b], worst[b] + fresh[a]))
            total.append(total[a] + total[b] + self.sizes[a] * fresh[b] + self.sizes[b] * fresh[a])
        return fresh, worst, total

    def witness(self, fresh, worst):
        if not self.nonempty:
            raise ValueError("empty historical archive has no positive query")
        epoch = max(self.nonempty, key=lambda i: worst[self.roots[i]])
        node = self.roots[epoch]
        cost, rank = worst[node], 0
        while node:
            a, b = self.children[node]
            if worst[a] + fresh[b] == worst[node]:
                node = a
            else:
                rank += self.sizes[a]
                node = b
        return epoch, rank, cost

    def prune(self, initial, budget, order=None):
        """Keep a feasible inclusion-minimal subset, updating only affected immutable ancestors."""
        saved = set(initial)
        fresh, worst, _ = self.evaluate(saved)
        if max(worst[r] for r in self.roots) > budget:
            raise ValueError("initial historical cache exceeds the promised budget")
        if order is None:
            order = sorted(saved, key=lambda i: (self.frequency[i], self.sizes[i], i))
        if len(order) != len(saved) or set(order) != saved:
            raise ValueError("invalid digest deletion order")
        updates = 0
        for term in order:
            saved.remove(term)
            pending = [term]
            queued = {term}
            undo = []
            while pending:
                v = heappop(pending)
                a, b = self.children[v]
                new = 0 if v in saved else 1 + fresh[a] + fresh[b]
                bound = max(worst[a] + fresh[b], worst[b] + fresh[a])
                if new == fresh[v] and bound == worst[v]:
                    continue
                undo.append((v, fresh[v], worst[v]))
                fresh[v], worst[v] = new, bound
                # Every term occurs under at least one released root. A violation
                # already here extends to a violating route at that root.
                if bound > budget:
                    saved.add(term)
                    for item, old_fresh, old_worst in undo:
                        fresh[item], worst[item] = old_fresh, old_worst
                    break
                for p in self.parents[v]:
                    if p not in queued:
                        queued.add(p)
                        heappush(pending, p)
            updates += len(undo)
        return saved, updates

    def materialize(self, archive, saved):
        """Version actual retained cells, including eviction dates, in the existing disk format."""
        digests = {self.digests[i] for i in saved}
        out = copy(archive)
        out.samples = []
        out.levels = frozenset(archive.level_pages)
        for log in archive.samples:
            new = Versions()
            for epoch, cells in zip(log.dates, log.values, strict=True):
                new.save(epoch, {k: v for k, v in cells.items() if v[1] in digests})
            out.samples.append(new)
        return out

    def minimum(self, budget):
        """Exact binary optimization on the immutable DAG. Intended for small correctness fixtures."""
        import numpy as np
        from scipy.optimize import Bounds, LinearConstraint, milp
        from scipy.sparse import coo_matrix
        if type(budget) is not int or budget < 0:
            raise ValueError("invalid cold hash budget")
        n = len(self.children)
        rows, cols, vals, rhs = [], [], [], []
        def inequality(terms, limit):
            row = len(rhs)
            for col, value in terms:
                rows.append(row)
                cols.append(col)
                vals.append(value)
            rhs.append(limit)
        # Three variables per term: a saved bit, cold reconstruction, and
        # worst extra sibling hashes along a real one-leaf query below it.
        for v, (a, b) in enumerate(self.children[1:], 1):
            inequality([(n+a,1),(n+b,1),(n+v,-1),(v,1-self.sizes[v])], -1)
            inequality([(2*n+a,1),(n+b,1),(2*n+v,-1)], 0)
            inequality([(2*n+b,1),(n+a,1),(2*n+v,-1)], 0)
        cost = np.r_[np.ones(n), np.zeros(2*n)]
        limits = np.r_[np.ones(n), np.array(self.sizes)-1, np.full(n,budget)].astype(float)
        limits[[0,n,2*n]] = 0
        matrix = coo_matrix((vals,(rows,cols)), shape=(len(rhs),3*n)).tocsr()
        result = milp(cost, integrality=cost, bounds=Bounds(0,limits),
                      constraints=LinearConstraint(matrix,-np.inf,rhs),
                      options={"mip_rel_gap": 0.0})
        if not result.success:
            raise ValueError("cache optimizer did not establish an integer optimum")
        chosen = {t for t, value in enumerate(result.x[:n]) if value > .5}
        _, w, _ = self.evaluate(chosen)
        assert len(chosen) == round(result.fun) and max(w) <= budget
        return chosen
