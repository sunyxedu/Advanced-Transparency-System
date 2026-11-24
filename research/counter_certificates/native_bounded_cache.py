"""Exact snapshot planning of native literals and sibling XORs with a bounded point-proof rebuild."""

from collections import namedtuple
from heapq import heappop, heappush

from historical_digest_cache import Terms

from packed_digit_runs import require


State = namedtuple('State', 'r q words left right edge literal')
PRIMITIVE = State(0, 0, 0, 0, 0, False, False)


def combine(left, right, budget, mixed):
    """R is the cost of a full native digest; Q is the largest single-key proof cost below."""
    best = {}
    def offer(r, q, cost, a, b, edge, literal):
        current = best.get((r,q))
        if current is None or cost < current.words:
            best[r,q] = State(r,q,cost,a,b,edge,literal)
    for a, x in enumerate(left):
        for b, y in enumerate(right):
            price = x.words+y.words
            for edge in range(1+int(mixed)):
                if edge:
                    q = max(x.q,y.q)
                    r = 1+min(x.r,y.r)
                else:
                    q = max(x.q+y.r, y.q+x.r)
                    r = 1+x.r+y.r
                if q <= budget:
                    cost = price+edge
                    offer(min(r,budget+1), q, cost, a,b, bool(edge), False)
                    offer(0,q,cost+1,a,b,bool(edge),True)
    # Sweep increasing R and Q. A cheaper preceding state within the prefix weakly dominates.
    frontier = []
    minimum = [float('inf')]*(budget+1)
    for key in sorted(best):
        state = best[key]
        if minimum[state.q] > state.words:
            frontier.append(state)
            for q in range(state.q, budget+1):
                minimum[q] = min(minimum[q],state.words)
    return frontier


class Plan:
    def __init__(self, pairs, roots, budget, *, mixed):
        require(isinstance(budget,int) and budget >= 0, 'invalid native SHA budget')
        j = len(pairs)
        shape_ids = [0]*j
        shapes = {}
        frontiers = [[PRIMITIVE]]
        for i in reversed(range(j)):
            a,b = pairs[i]
            require(min(a,b) > i, 'non-topological original native children')
            key = (shape_ids[a] if a < j else 0, shape_ids[b] if b < j else 0)
            if key not in shapes:
                shapes[key] = len(frontiers)
                frontiers.append(combine(frontiers[key[0]], frontiers[key[1]], budget, mixed))
            shape_ids[i] = shapes[key]
        self.literals = set()
        self.edges = set()
        self.root_words = []
        self.root_work = []
        seen = set()
        for root in roots:
            if not (0 <= root < j):
                self.root_words.append(0)
                self.root_work.append(0)
                continue
            front = frontiers[shape_ids[root]]
            k = min(range(len(front)), key=lambda k:(front[k].words,front[k].q,front[k].r))
            self.root_words.append(front[k].words)
            self.root_work.append(front[k].q)
            pending = [(root,k)]
            while pending:
                v, state = pending.pop()
                if v >= j or (v,state) in seen:
                    continue
                seen.add((v,state))
                s = frontiers[shape_ids[v]][state]
                if s.literal:
                    self.literals.add(v)
                if s.edge:
                    self.edges.add(v)
                a,b = pairs[v]
                pending.extend(((b,s.right),(a,s.left)))
        self.states = sum(map(len,frontiers))
        self.shapes = len(frontiers)
        self.traced = len(seen)


def bounds(pairs, ops):
    """Exact uncapped work of the selected archive, including any available algebraic closure."""
    j = len(pairs)
    r, q = [0]*(j+1), [0]*(j+1)
    for i in reversed(range(j)):
        a,b = (min(v,j) for v in pairs[i])
        edge = ops[i]&2
        r[i] = 0 if ops[i]&1 else 1+(min(r[a],r[b]) if edge else r[a]+r[b])
        q[i] = max(q[a],q[b]) if edge else max(q[a]+r[b],q[b]+r[a])
        if edge and r[b] < r[a]:
            ops[i] |= 4
    return r,q


def literal_controls(history, roots, budget, planned):
    """Use the existing immutable-DAG deletion control and a disjoint-birth lower certificate."""
    j = history.branch_rows
    birth, life = [0]*j, [0]*j
    for s, first in enumerate(history.branch_starts):
        dates = history.site_epochs[s]
        for i, (e, end) in enumerate(zip(dates, [*dates[1:], history.epochs+1], strict=True), first):
            birth[i], life[i] = e, end-e
    fresh = [tuple(u if u < j and birth[u] == birth[i] else j for u in pair)
             for i,pair in enumerate(history.pairs)]
    fresh_roots = [u if 0 <= u < j and birth[u] == e else j for e,u in enumerate(roots)]
    lower = sum(Plan(fresh, fresh_roots, budget, mixed=False).root_words)
    dag = Terms.__new__(Terms)
    dag.children, dag.parents, dag.sizes = [(0,0)], [[] for _ in range(j+1)], [1]
    dag.frequency = [0,*reversed(life)]
    for i in reversed(range(j)):
        a,b = (j-u if u < j else 0 for u in history.pairs[i])
        dag.children.append((a,b))
        dag.sizes.append(dag.sizes[a]+dag.sizes[b])
        for u in {a,b}-{0}:
            dag.parents[u].append(j-i)
    dag.roots = [j-i if 0 <= i < j else 0 for i in roots]
    starts = {'snapshot_union': {j-i for i in planned.literals}, 'all_labels': set(range(1,j+1))}
    candidates, work = {}, {}
    for name, start in starts.items():
        chosen, edits = dag.prune(start,budget)
        candidates[name] = {j-i for i in chosen}
        work[name] = dict(kept=len(chosen), touched=edits)
    best = min(candidates,key=lambda key:len(candidates[key]))
    require(lower <= len(candidates[best]), 'invalid historical literal lower bound')
    return candidates[best], dict(birth_lower=lower,snapshot_lower=max(planned.root_words,default=0),
                                  candidates=work, chosen=best)


def prune_mixed(history, literals, edges, budget):
    """Greedy deletion on the actual immutable version DAG, then allow algebraic closure at encoding."""
    j, pairs = history.branch_rows, history.pairs
    ops = bytearray((i in literals)+2*(i in edges) for i in range(j))
    r,q = bounds(pairs,ops)
    require(max(q,default=0) <= budget, 'infeasible initial local archive')
    parents, size, life = [[] for _ in range(j)], [1]*(j+1), [0]*j
    for i in reversed(range(j)):
        a,b = (min(v,j) for v in pairs[i])
        size[i] = size[a]+size[b]
        for u in {a,b}-{j}:
            parents[u].append(i)
    for s,first in enumerate(history.branch_starts):
        dates = history.site_epochs[s]
        for i,(e,end) in enumerate(zip(dates,[*dates[1:],history.epochs+1],strict=True),first):
            life[i] = end-e
    candidates = [(i,1) for i in literals]+[(i,2) for i in edges]
    candidates.sort(key=lambda c:(life[c[0]],size[c[0]],c[1],c[0]))
    edits = 0
    for term,flag in candidates:
        ops[term] &= ~flag
        todo, queued, undo = [-term], {term}, []
        while todo:
            v = -heappop(todo)
            a,b = (min(u,j) for u in pairs[v])
            edge = ops[v]&2
            nr = 0 if ops[v]&1 else 1+(min(r[a],r[b]) if edge else r[a]+r[b])
            nq = max(q[a],q[b]) if edge else max(q[a]+r[b],q[b]+r[a])
            if nr == r[v] and nq == q[v]:
                continue
            undo.append((v,r[v],q[v]))
            r[v],q[v] = nr,nq
            if nq > budget:
                ops[term] |= flag
                for old,oldr,oldq in undo:
                    r[old],q[old] = oldr,oldq
                break
            for p in parents[v]:
                if p not in queued:
                    heappush(todo,-p)
                    queued.add(p)
        edits += len(undo)
    return {i for i,v in enumerate(ops) if v&1}, {i for i,v in enumerate(ops) if v&2}, edits
