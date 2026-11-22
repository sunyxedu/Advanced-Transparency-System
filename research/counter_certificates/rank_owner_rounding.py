"""Certificate-priced, deterministic threshold rounding for native multi-owner payload routes."""

from dataclasses import dataclass
from math import ceil

from packed_digit_runs import require


@dataclass(frozen=True)
class OpeningModel:
    tariffs: tuple
    parents: tuple
    trees: tuple
    fixed: tuple
    groups: tuple
    base: int
    additional: tuple = ()

    def implications(self):
        n = len(self.tariffs)
        result = [(v,p,v) for v,p in enumerate(self.parents) if p >= 0]
        result.extend((v,p,n+i) for i,(v,p) in enumerate(self.additional))
        return result

    def prerequisites(self):
        incoming = [[] for _ in self.tariffs]
        for v,p,_ in self.implications():
            require(0 <= p < v < len(incoming) and self.trees[v] == self.trees[p],
                    "invalid within-tree implication")
            incoming[v].append(p)
        return incoming

    def allowed(self):
        n = len(self.tariffs)
        require(len(self.parents) == len(self.trees) == len(self.fixed) == n and type(self.base) is int,
                "invalid tree exposure model")
        incoming = self.prerequisites()
        allowed = [True]*n
        for v, parent in enumerate(self.parents):
            require(parent == -1 or 0 <= parent < v and self.trees[parent] == self.trees[v],
                    "invalid tree parent")
            require(self.fixed[v] in (-1,0,1), "invalid fixed opening")
            allowed[v] = self.fixed[v] != 0 and all(allowed[p] for p in incoming[v])
            require(allowed[v] or self.fixed[v] != 1, "inconsistent fixed tree path")
        for group in self.groups:
            require(group and len({self.trees[v] for v in group}) == len(group)
                    and any(allowed[v] for v in group), "infeasible or repeated tree owner")
        return allowed

    def value(self, x, unit=1):
        require(len(x) == len(self.tariffs) and all(type(a) is int and 0 <= a <= unit for a in x),
                "invalid fractional exposure")
        require(all(parent < 0 or x[v] <= x[parent] for v,parent in enumerate(self.parents))
                and all(x[v] <= x[p] for v,p in self.additional)
                and all(v < 0 or a == v*unit for a,v in zip(x,self.fixed,strict=True))
                and all(sum(x[v] for v in group) >= unit for group in self.groups), "invalid route constraints")
        return self.base*unit + sum(c*a for c,a in zip(self.tariffs,x,strict=True))

    def dual(self, unit, edges, cover):
        """Any nonnegative multiplier vector gives a lower bound, including after pricing roundoff."""
        require(type(unit) is int and unit > 0 and len(edges) == len(self.tariffs)+len(self.additional)
                and len(cover) == len(self.groups) and all(type(v) is int and v >= 0 for v in (*edges,*cover)),
                "invalid lower-bound prices")
        offset, coefficients = unit*self.base + sum(cover), [unit*c for c in self.tariffs]
        require(all(edges[v] == 0 for v,p in enumerate(self.parents) if p < 0), "priced a nonexistent tree edge")
        for v,parent,slot in self.implications():
            coefficients[v] += edges[slot]
            coefficients[parent] -= edges[slot]
        for price, group in zip(cover,self.groups,strict=True):
            for v in group:
                coefficients[v] -= price
        for c, flag in zip(coefficients,self.fixed,strict=True):
            offset += min(0,c) if flag < 0 else c*flag
        return offset


def propose(model, *, precision=20):
    """Use a numerical LP only to suggest a feasible primal point and exact rational dual prices."""
    from scipy.optimize import linprog
    from scipy.sparse import coo_matrix

    require(type(precision) is int and 0 <= precision <= 50, "invalid rounding precision")
    allowed = model.allowed()
    n, unit = len(allowed), 1 << precision
    if not n:
        return unit, (), (), ()
    rows, cols, data, edge_vars = [], [], [], []
    for v,parent,slot in model.implications():
        i = len(edge_vars)
        rows.extend((i,i))
        cols.extend((v,parent))
        data.extend((1,-1))
        edge_vars.append(slot)
    for i, group in enumerate(model.groups, len(edge_vars)):
        rows.extend([i]*len(group))
        cols.extend(group)
        data.extend([-1]*len(group))
    rhs = [0]*len(edge_vars) + [-1]*len(model.groups)
    mat = coo_matrix((data,(rows,cols)),shape=(len(rhs),n)).tocsr()
    bounds = [(0,1) if f < 0 else (f,f) for f in model.fixed]
    result = linprog(model.tariffs, A_ub=mat, b_ub=rhs, bounds=bounds, method="highs")
    require(result.success, "no LP price or primal proposal")
    x = [min(unit,max(0,ceil(float(a)*unit))) if f < 0 else f*unit
         for a,f in zip(result.x,model.fixed,strict=True)]
    for v, ok in enumerate(allowed):
        if not ok:
            x[v] = 0
    for group in model.groups:
        short = unit - sum(x[v] for v in group)
        if short > 0:
            best = max((v for v in group if allowed[v]), key=x.__getitem__)
            x[best] += short
    incoming = model.prerequisites()
    for v in reversed(range(n)):
        for parent in incoming[v]:
            x[parent] = max(x[parent],x[v])
    model.value(x,unit)
    values = [max(0,int(-float(v)*unit)) for v in result.ineqlin.marginals]
    edges = [0]*(n+len(model.additional))
    for v,price in zip(edge_vars,values[:len(edge_vars)],strict=True):
        edges[v] = price
    return unit, tuple(x), tuple(edges), tuple(values[len(edge_vars):])


def round_routes(model, unit, x):
    """Derandomize independent minimum-of-r thresholds with integer conditional expectations."""
    model.allowed()
    fractional = model.value(x,unit)
    require(fractional >= 0, "negative physical route cost")
    p = len(model.groups)
    rounds = max(1,(4*p-1).bit_length())
    degree = max((len(g) for g in model.groups),default=0)
    trial = unit**rounds
    scale = trial**degree
    penalty = 2*rounds*fractional if fractional else unit
    tree_nodes = {}
    for v,tree in enumerate(model.trees):
        tree_nodes.setdefault(tree,[]).append(v)
    owners = [[] for _ in x]
    factors = {}
    zero, remaining = [0]*p, [scale]*p
    for pos,group in enumerate(model.groups):
        for v in group:
            owners[v].append(pos)
            if v not in factors:
                factors[v] = (unit-x[v])**rounds
            if factors[v]:
                remaining[pos] = remaining[pos]//trial * factors[v]
            else:
                zero[pos] += 1
    covered, selected = [False]*p, [0]*len(x)
    for nodes in tree_nodes.values():
        changes = {unit:0}
        for v in nodes:
            delta = model.tariffs[v]*unit*scale
            for pos in owners[v]:
                if covered[pos]:
                    continue
                if factors[v]:
                    remaining[pos] = remaining[pos]//factors[v]*trial
                else:
                    zero[pos] -= 1
                if not zero[pos]:
                    delta -= penalty*remaining[pos]
            if x[v] > 0:
                changes[x[v]] = changes.get(x[v],0) + delta
        value = 0
        best, threshold = None, unit
        for level in sorted(changes,reverse=True):
            value += changes[level]
            if best is None or value < best:
                best, threshold = value, level
        for v in nodes:
            if x[v] >= threshold:
                selected[v] = 1
                for pos in owners[v]:
                    covered[pos] = True
    require(all(covered), "rounding omitted an original record")
    cost = model.value(selected)
    require(2*unit*cost <= 3*rounds*fractional, "missing physical frontier cost bound")
    if degree:
        # A threshold at most 1/degree covers every position without random
        # choices. Sweep the remaining breakpoints to get the best such cut.
        global_cost = model.base
        more = {}
        for v,level in enumerate(x):
            if level*degree >= unit:
                global_cost += model.tariffs[v]
            elif level:
                more[level] = more.get(level,0) + model.tariffs[v]
        threshold = (unit+degree-1)//degree
        global_best = global_cost
        for level in sorted(more,reverse=True):
            global_cost += more[level]
            if global_cost < global_best:
                global_best,threshold = global_cost,level
        require(unit*global_best <= degree*fractional, "missing bounded-ownership cost bound")
        if global_best < cost:
            selected = [int(level >= threshold) for level in x]
            cost = model.value(selected)
            require(cost==global_best, "changed common-threshold route")
    return tuple(selected), rounds, cost


def native_model(native, raw, post, options, wanted, prebound, constant):
    """Convert native complemented posting indicators to ordinary positive tree openings."""
    n = len(native.costs)
    trees, inverted = [None]*n, [False]*n
    for v in raw.values():
        trees[v] = (0,)
    for (key,root,_),v in post.items():
        trees[v], inverted[v] = (1,key,root), True
    # Bulk completion flags are emitted after their child prerequisites. They
    # use the same complemented polarity and threshold as those descendants.
    for a,b in native.arcs:
        if trees[b] is None and trees[a] is not None:
            require(inverted[a], "unknown auxiliary raw-tree variable")
            trees[b],inverted[b] = trees[a],True
    require(all(t is not None for t in trees), "unpriced route variable")
    fixed, parents, additional = [-1]*n, [-1]*n, []
    for v,flag in native.fixed:
        value = int(bool(flag) ^ inverted[v])
        require(fixed[v] in (-1,value), "inconsistent native route")
        fixed[v] = value
    groups = tuple((raw[p,1], *options[p]) for p in wanted if p not in prebound)
    pairs = {tuple(reversed(g)) for g in groups if len(g)==2}
    for a,b in native.arcs:
        if trees[a] != trees[b]:
            require((a,b) in pairs, "unknown cross-tree constraint")
        else:
            child,parent = (b,a) if inverted[a] else (a,b)
            if parents[child] < 0:
                parents[child] = parent
            elif parents[child] != parent:
                additional.append((child,parent))
    tariffs = tuple(-c if f else c for c,f in zip(native.costs,inverted,strict=True))
    base = constant + sum(c for c,f in zip(native.costs,inverted,strict=True) if f)
    return OpeningModel(tariffs,tuple(parents),tuple(trees),tuple(fixed),groups,base,tuple(additional)),inverted


def approximate(native, raw, post, options, wanted, prebound, constant, *, precision=20,
                prices=None, retain_prices=None):
    """Return an ordinary native plan and exact bounds. This hook never invokes a max-flow solver."""
    model, inverted = native_model(native,raw,post,options,wanted,prebound,constant)
    if prices is None:
        unit, x, edges, cover = propose(model,precision=precision)
    else:
        unit, x, edges, cover = (prices[k] for k in ("unit","primal","edges","cover"))
    if retain_prices is not None:
        retain_prices.update(unit=unit,primal=tuple(x),edges=tuple(edges),cover=tuple(cover))
    selected, rounds, cost = round_routes(model,unit,x)
    lower = model.dual(unit,edges,cover)
    actual = tuple(bool(a)^f for a,f in zip(selected,inverted,strict=True))
    score = sum(c for c,take in zip(native.costs,actual,strict=True) if take)
    require(score+constant==cost and all(actual[v]==f for v,f in native.fixed)
            and all(not actual[a] or actual[b] for a,b in native.arcs),"inconsistent rounded native tree")
    return score, actual, dict(certified_lower=-((-lower)//unit), fractional_numerator=model.value(x,unit),
                               dual_numerator=lower, denominator=unit, rounds=rounds,
                               tree_count=len(set(model.trees)), uncovered_positions=len(model.groups))
