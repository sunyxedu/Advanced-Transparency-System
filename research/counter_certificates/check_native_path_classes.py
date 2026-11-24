"""Audit arbitrary-code lower certificates and compare first differing native operands in growing tries."""

from functools import cache
from itertools import chain
from types import SimpleNamespace

from ct_cold_disclosure import TreeHash
from native_parent_words import ZERO, xor
from native_path_disclosure import Disclosure, Paths
from native_path_gauges import Classes
from packed_digit_runs import require
from rank_page_cover import Directory
from vindex_external_audit import bit, mpt_join, mpt_leaf, split
from vindex_history import leaf as position_leaf


def audit(history, dates):
    g = Paths(history.pairs,(r-1 for r in history.root_ids))
    code = Classes(g)
    words = code.words_for(history.hashes)
    require(len(words) == code.words, 'path class archive has the wrong dimension')
    @cache
    def covers(v, color):
        if code.rep.get(v) == color:
            return True
        return v < g.j and all(covers(c,color) for c in g.pairs[v])
    exceptions = []
    for p,(a,b) in enumerate(g.pairs):
        for x,y in ((a,b),(b,a)):
            if x in code.rep and code.rep.get(y) != code.rep[x]:
                require(covers(y,code.rep[x]), 'some historical key has no previously computed reference')
                exceptions.append((p,x,y))
    scheduled,trials = code.certificate()
    ordered = Disclosure(g).chronological(dates)
    def replay(d):
        known = {v:history.hashes[v] for v in chain(g.roots,d.seeds)}
        for p,u,x in d.steps:
            path = d.witness(p,u)
            pivot = path.index(p)
            tail = path[pivot+1:]
            require((d.bottom_up or path[0] in g.roots) and tail and tail[0] == u and path[-1] >= g.j
                    and all(b in g.pairs[a] for a,b in zip(path,path[1:]))
                    and all(v in known or v >= g.j for v in path if v != p)
                    and set(g.pairs[p]) == {u,x} and x not in known, 'illegal simulated native hash path')
            value = words.get(x,ZERO)
            if x in code.rep:
                ref = next((z for z in tail if code.rep.get(z) == code.rep[x]),None)
                require(ref is not None, 'path did not acquire its native gauge')
                value = xor(xor(value,words.get(ref,ZERO)),known[ref])
            require(value == history.hashes[x], 'failed reconstruction of an opaque native label')
            known[x] = value
        require(g.members <= known.keys(), 'native extraction missed a version')
    replay(scheduled)
    replay(ordered)
    receipt = dict(nonpublic=len(g.members), incidence_words=len(g.members)-len(g.floating),
                   class_words=code.words, canonical_lower=len(scheduled.steps), arbitrary_order_lower=len(ordered.steps),
                   canonical_seeds=len(scheduled.seeds), arbitrary_order_seeds=len(ordered.seeds), seed_trials=trials,
                   extra_classes=code.extra, exceptional_orientations=len(exceptions))
    return code,exceptions,receipt


def growing(cells):
    """In each cell A and C exist first, B is grafted next, then a new key is grafted above A/B."""
    values = {}
    histories = {}
    ordinal = 0
    unique, nodes, born, hashes, masses = {},[],[],[],[]
    def intern(key, t, digest, mass):
        if key not in unique:
            unique[key] = len(nodes)
            nodes.append(key)
            hashes.append(digest)
            masses.append(mass)
            born.append(t)
        return unique[key]
    def build(keys,t):
        if len(keys) == 1:
            k = keys[0]
            return intern(('leaf',k,values[k]),t,mpt_leaf(k,values[k]),1)
        test = split(keys[0],keys[-1])
        mid = next(i for i,k in enumerate(keys) if bit(k,test))
        a,b = build(keys[:mid],t), build(keys[mid:],t)
        return intern(('fork',test,a,b),t,mpt_join(test,hashes[a],hashes[b]),len(keys))
    roots = []
    for t,indices in enumerate(((0,1,8,9),(2,3),(4,8)),1):
        for cell in range(cells):
            for i in indices:
                k = f'{cell:04x}.'.encode()+bytes([64+i])
                if k not in histories:
                    histories[k] = Directory(TreeHash,False)
                histories[k].append_leaf(position_leaf(ordinal))
                values[k] = histories[k].root()
                ordinal += 1
        roots.append(build(sorted(values),t))
    proper = sorted((v for v,node in enumerate(nodes) if node[0] == 'fork'),key=lambda v:(-masses[v],v))
    order = proper + [v for v,node in enumerate(nodes) if node[0] == 'leaf']
    ids = {v:i for i,v in enumerate(order)}
    parents = [(ids[nodes[v][2]],ids[nodes[v][3]]) for v in proper]
    epochs = [[] for _ in range(4)]
    for i,v in enumerate(proper):
        epochs[born[v]].append(i)
    return SimpleNamespace(pairs=parents, hashes=[hashes[v] for v in order], root_ids=[0,*[ids[r]+1 for r in roots]]),epochs


def confusion(history):
    g = Paths(history.pairs,(v-1 for v in history.root_ids))
    coordinate = {x:i for i,x in enumerate(sorted(g.members))}
    path_sides = []
    def descend(p,trail):
        if p >= g.j:
            path_sides.append(trail[::-1])
            return
        a,b = g.pairs[p]
        descend(a,[*trail,(p,b)])
        descend(b,[*trail,(p,a)])
    for root in g.roots:
        descend(root,[])
    size = 1 << len(coordinate)
    compatible = set()
    for mask in range(1,size):
        hidden = {x for x,i in coordinate.items() if mask >> i & 1}
        def conflict(trail):
            for p,side in trail:
                if side in hidden:
                    return True
                if p in hidden:
                    return False
            return False
        @cache
        def cut(v):
            return v in hidden or v < g.j and all(cut(u) for u in g.pairs[v])
        stable = all(x not in hidden or cut(y) for a,b in g.pairs for x,y in ((a,b),(b,a)))
        require(stable == (not any(conflict(path) for path in path_sides)), 'confusion and cut tests disagree')
        if stable:
            compatible.add(mask)
    # Translation by an assignment preserves every edge, so a largest fibre may contain zero.
    def clique(candidates):
        best = 0
        while len(candidates) > best:
            v = candidates.pop()
            best = max(best,1+clique({u for u in candidates if u^v in compatible}))
        return best
    largest = 1+clique(compatible.copy())
    return dict(assignments=size, old_paths=len(path_sides), valid_differences=len(compatible),
                maximum_indistinguishable_family=largest, necessary_colors=(size+largest-1)//largest)


if __name__ == '__main__':
    for cells in (1,2,4,8,32):
        history,epochs = growing(cells)
        code,_,counts = audit(history,epochs)
        require(counts['incidence_words']-code.words == cells and counts['canonical_lower'] == code.words,
                'independent growing cells failed to separate path classes from sibling incidence')
        if cells == 1:
            graph = confusion(history)
            require(graph['necessary_colors'] == 1 << code.words, 'nonlinear and path-code optima disagree')
            print(graph)
        print(cells,counts)
