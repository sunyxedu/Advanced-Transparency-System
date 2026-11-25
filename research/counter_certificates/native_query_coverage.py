"""Price marginal native proof work on the immutable version DAG and respect a certified retention budget."""

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from heapq import heapify, heappop, heappush, nlargest

from packed_digit_runs import require


def certificate_groups(periods, dates, budgets):
    groups = defaultdict(list)
    mandatory, unavailable = [], []
    for i, (a,b) in enumerate(periods):
        start, stop = bisect_left(dates,a), bisect_right(dates,b)
        if stop == start:
            unavailable.append(i)
        elif stop == start + 1:
            groups[dates[start]].append(i)
        else:
            mandatory.append(i)
    quotas = {t:len(group)-budgets[t] for t,group in groups.items()}
    require(all(len(groups.get(t, ()))>=budgets[t] for t in dates), "invalid exhausted certificate-date budget")
    return mandatory, unavailable, dict(groups), quotas


def partition_sufficient(periods, budgets, unavailable, groups):
    """Maximum possible misses at each original date, over all bases of the certificate partition."""
    epochs = len(budgets)
    changes = [0] * (epochs + 1)
    for i in unavailable:
        a,b = periods[i]
        changes[a] += 1
        changes[b+1] -= 1
    # A term that hits just one certificate date can reach only the gaps immediately on its sides.
    for t, group in groups.items():
        events = Counter()
        for i in group:
            a,b = periods[i]
            events[a] += 1
            events[b+1] -= 1
        live = previous = 0
        for date, delta in sorted(events.items()):
            live += delta
            missed = min(budgets[t],live)
            changes[date] += missed-previous
            previous = missed
    worst, active = [], 0
    for t in range(epochs):
        active += changes[t]
        worst.append(active)
    return worst


def all_name_demand(plan):
    """Exactly one independent proof of every extant registered name at every real old root."""
    n = len(plan.hashes)
    life = [0]*n
    # Previously published digests can remain proper descendants after root-changing grafts.
    for site, dates in enumerate(plan.site_epochs):
        start = (plan.branch_starts[site] if site < len(plan.branch_starts)
                 else plan.branch_rows+plan.leaf_starts[site-len(plan.branch_starts)])
        for i,(a,b) in enumerate(zip(dates,[*dates[1:],plan.epochs+1],strict=True),start):
            life[i] = b-a
    leaves, demand = [1]*n, [0]*n
    for physical in range(1,n+1):
        i = plan.id_by_old[physical]
        if i < plan.branch_rows:
            l,r = plan.pairs[i]
            leaves[i] = leaves[l]+leaves[r]
            demand[l] += leaves[r]*life[i]
            demand[r] += leaves[l]*life[i]
    return demand


class Marginals:
    def __init__(self,plan,demand,already):
        self.children = plan.pairs
        n = len(plan.hashes)
        self.parents = [[] for _ in range(n)]
        self.cached = bytearray(n)
        for v in already:
            self.cached[v] = 1
        self.fresh = [0]*n
        self.visits = 0
        self.reach = list(demand)
        for physical in range(1,n+1):
            v = plan.id_by_old[physical]
            work = 1
            if v < len(self.children):
                for c in self.children[v]:
                    self.parents[c].append(v)
                    work += self.fresh[c]
            if not self.cached[v]:
                self.fresh[v] = work
        self.cost = sum(a*b for a,b in zip(demand,self.fresh,strict=True))
        for physical in range(n,0,-1):
            v = plan.id_by_old[physical]
            if v < len(self.children) and not self.cached[v]:
                for c in self.children[v]:
                    self.reach[c] += self.reach[v]

    def gain(self,v):
        return self.reach[v]*self.fresh[v]

    def buy(self,v):
        require(not self.cached[v],"duplicate cached word")
        fresh,reach = self.fresh[v],self.reach[v]
        self.cost -= fresh*reach
        self.cached[v] = 1
        self.fresh[v] = 0
        # Each original version is a proper tree: no ancestor contains the same node twice.
        pending = list(self.parents[v])
        while pending:
            p = pending.pop()
            if not self.cached[p]:
                self.fresh[p] -= fresh
                self.visits += 1
                pending.extend(self.parents[p])
        pending = list(self.children[v]) if v < len(self.children) and reach else []
        while pending:
            c = pending.pop()
            self.reach[c] -= reach
            self.visits += 1
            if c < len(self.children) and not self.cached[c]:
                pending.extend(self.children[c])


def global_cost_lower(state, rows, classification):
    """An upper bound on further coverage by any minimum cache implies this lower bound on final work."""
    must,_,groups,quotas = classification
    extra = sum(state.gain(rows[i]) for i in must)
    for t,group in groups.items():
        extra += sum(nlargest(quotas[t],(state.gain(rows[i]) for i in group)))
    return max(0,state.cost-extra)


def greedy_cache(plan, rows, periods, original, budgets, dates, demand, pins):
    classification = certificate_groups(periods, dates, budgets)
    must,never,groups,quotas = classification
    worst = partition_sufficient(periods,budgets,never,groups)
    sufficient = all(a<=b for a,b in zip(worst,budgets,strict=True))
    if sufficient:
        pools = groups
        limits = quotas.copy()
        fixed = must
    else:
        pools = defaultdict(list)
        for i,interval in enumerate(periods):
            pools[interval].append(i)
        limits = {label:sum(original[i] for i in group) for label,group in pools.items()}
        fixed = []
    selected = bytearray(len(rows))
    for i in fixed:
        selected[i] = 1
    labels = {}
    for label,group in pools.items():
        if limits[label] == len(group):
            for i in group:
                selected[i] = 1
        elif limits[label]:
            labels.update((i,label) for i in group)
    given = pins | {i for i,flag in zip(rows,selected,strict=True) if flag}
    state = Marginals(plan,demand,given)
    baseline = state.cost
    lower = global_cost_lower(state,rows,classification)
    heap = [(-state.gain(rows[i]),i) for i in labels]
    heapify(heap)
    pops = 0
    additions = 0
    while heap:
        old,i = heappop(heap)
        pops += 1
        label = labels[i]
        if not limits[label]:
            continue
        gain = state.gain(rows[i])
        if -old != gain:
            require(0<=gain < -old,"native marginal increased after a cache insertion")
            heappush(heap, (-gain,i))
            continue
        state.buy(rows[i])
        selected[i] = 1
        limits[label] -= 1
        additions += 1
        if additions & (additions-1) == 0:
            lower = max(lower,global_cost_lower(state,rows,classification))
    require(sum(selected)==sum(original),"partition optimizer changed minimum native storage")
    lower = max(lower,global_cost_lower(state,rows,classification))
    return selected,dict(work=state.cost, lower_work=lower, work_before_optional=baseline,
                         feasible_whole_partition=sufficient, possible_overrun=max([0,*(a-b for a,b in zip(worst,budgets))]),
                         forced_retained=len(must),forced_omitted=len(never),optional_classes=len(groups),
                         greedy_buys=additions,queue_pops=pops,updated_dag_vertices=state.visits)
