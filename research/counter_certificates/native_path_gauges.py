"""Use earlier authenticated path values when a peer's entire subtree meets one class."""

from collections import defaultdict

from native_parent_words import factor, xor
from native_path_disclosure import Disclosure
from packed_digit_runs import require


def cut_classes(g):
    """Find new disjoint classes among versions whose sibling component has a public endpoint."""
    closure = Disclosure(g, bottom_up=True)
    closure.supply(x for nodes in g.floating.values() for x in nodes)
    hidden = {x for x in g.members if not closure.known[x]}
    edges = []
    pending = set()
    for x in hidden:
        for p in g.parents[x]:
            a,b = g.pairs[p]
            peer = b if a == x else a
            require(peer < g.j, 'class would require an opened primitive to carry an unknown label')
            edges.append((x,peer))
            if peer not in hidden:
                pending.add(peer)
    visited = set()
    while pending:
        v = pending.pop()
        if v in visited:
            continue
        visited.add(v)
        for u in g.pairs[v]:
            require(u < g.j, 'native stopping set missed a path to a primitive')
            edges.append((v,u))
            if u not in hidden:
                pending.add(u)
    reps = factor(edges,g.j)
    groups = defaultdict(list)
    for x in sorted(hidden):
        groups[reps[x]].append(x)
    return list(groups.values())


class Classes:
    def __init__(self, paths):
        self.paths = paths
        extra = cut_classes(paths)
        self.extra = len(extra)
        self.groups = [*paths.floating.values(), *extra]
        self.rep = {}
        for group in self.groups:
            for v in group:
                require(v not in self.rep, 'overlapping one-reference path classes')
                self.rep[v] = group[0]
        self.words = len(paths.members)-len(self.groups)

    def words_for(self, labels):
        """Digest-bearing state only. Geometry, issued roots and primitive attachments are separate inputs."""
        return {x:(xor(labels[x],labels[self.rep[x]]) if x in self.rep else labels[x])
                for x in self.paths.members if self.rep.get(x) != x}

    def certificate(self, max_trials=64):
        """Attempt to certify this upper bound with one true seed per independent class."""
        g = self.paths
        def run(seeds):
            d = Disclosure(g, bottom_up=True)
            d.supply(seeds.values())
            return d
        order = lambda x: (g.mass[x], x)
        choice = {vs[0]:(min(vs, key=order) if g.reps[vs[0]] != g.j else vs[0]) for vs in self.groups}
        d = run(choice)
        trials = 0
        while len(d.steps) < self.words and trials < max_trials:
            for x in sorted(g.members):
                if d.known[x] or x not in self.rep:
                    continue
                trials += 1
                proposed = dict(choice)
                proposed[self.rep[x]] = x
                q = run(proposed)
                if len(q.steps) > len(d.steps):
                    choice, d = proposed, q
                    break
                if trials >= max_trials:
                    break
            else:
                break
        for x in sorted(g.members, key=order):
            if not d.known[x]:
                d.seed(x)
        require(len(d.steps) <= self.words and len(d.seeds)+len(d.steps) == len(g.members),
                'inconsistent lower or upper native disclosure certificate')
        return d, trials


def references(ordered, expanded, children, group):
    """Resolve each hidden word from one earlier genuine digest on one occupied path."""
    lead, out = {}, {}
    requests = defaultdict(list)
    for p in reversed(ordered):
        if p not in children:
            lead[p] = p
            continue
        a,b = children[p]
        visible = [x for x in (a,b) if x in expanded]
        require(visible, 'expanded fork has no genuine requested terminal')
        lead[p] = lead[visible[0]]
        for x in (a,b):
            color = group(x)
            if x not in expanded and color is not None:
                if group(visible[0]) == color:
                    out[x] = visible[0]
                else:
                    requests[lead[p]].append((p,x,color))
    active = {}
    stack = [(ordered[0],False,None)] if ordered else []
    while stack:
        v, leaving, old = stack.pop()
        color = group(v)
        if leaving:
            if color is not None:
                if old is None:
                    del active[color]
                else:
                    active[color] = old
            continue
        if color is not None:
            old = active.get(color)
            active[color] = v
        stack.append((v,True,old))
        if v not in children:
            for parent,x,color in requests[v]:
                r = active.get(color)
                require(r is not None and r > parent, 'native hidden peer lacks a lower same-class reference')
                out[x] = r
        else:
            for u in reversed(children[v]):
                if u in expanded:
                    stack.append((u,False,None))
    return out
