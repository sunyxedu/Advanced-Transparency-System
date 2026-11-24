"""Exact dual lower certificates with a few piecewise-constant date prices per immutable version."""

from collections import defaultdict

from native_bounded_cache import PRIMITIVE, combine
from native_literal_date_certificate import Certificate
from packed_digit_runs import require


def refine(history, budget, groups=4, rounds=5, units=65536):
    c = Certificate(history,budget)
    groups = min(groups,c.n)
    require(groups and rounds > 0 and units > 0, 'empty date-price schedule')
    which = [(e*groups)//c.n for e in range(c.n)]
    cumulative = [[0]*(c.n+1) for _ in range(groups)]
    for k in range(groups):
        for e,z in enumerate(which,1):
            cumulative[k][e] = cumulative[k][e-1]+(k == z)
    live = [[row[b]-row[a-1] for row in cumulative] for a,b in zip(c.birth,c.end,strict=True)]
    share = []
    for counts in live:
        n = sum(counts)
        values = [units*x//n for x in counts]
        values[max(range(groups),key=counts.__getitem__)] += units-sum(values)
        share.append(values)
    best, history_bounds = None, []
    for step in range(rounds):
        used = [[0]*groups for _ in range(c.j)]
        fees = [0]*c.n
        for k in range(groups):
            price = [share[i][k]//counts[k] if counts[k] and i not in c.free else 0 for i,counts in enumerate(live)]
            ids, lookup, fronts = [0]*(c.j+1), {}, [[PRIMITIVE]]
            for i in reversed(range(c.j)):
                a,b = c.pairs[i]
                x,y = ids[min(a,c.j)],ids[min(b,c.j)]
                key = x,y,price[i]
                if key not in lookup:
                    lookup[key] = len(fronts)
                    fronts.append(combine(fronts[x],fronts[y],budget,False,head_price=price[i]))
                ids[i] = lookup[key]
            reach = {}
            for e,z in enumerate(which,1):
                root = c.roots[e]
                if z == k and 0 <= root < c.j:
                    states = fronts[ids[root]]
                    take = min(range(len(states)),key=lambda s:(states[s].words, states[s].q, states[s].r))
                    fees[e-1] = states[take].words
                    reach.setdefault(root,defaultdict(int))[take] += 1
            for i in range(c.j):
                if i not in reach:
                    continue
                a,b = c.pairs[i]
                for ix,multiple in reach.pop(i).items():
                    state = fronts[ids[i]][ix]
                    if state.literal:
                        used[i][k] += multiple
                    for u,s in ((a,state.left),(b,state.right)):
                        if u < c.j:
                            reach.setdefault(u,defaultdict(int))[s] += multiple
            require(sum(price[i]*used[i][k] for i in range(c.j)) == sum(fees[e] for e,z in enumerate(which) if z == k),
                    'date-price traceback does not attain the weighted snapshot minima')
        lower = (sum(fees)+units-1)//units
        history_bounds.append(lower)
        if best is None or sum(fees) > sum(best['fees']):
            best = dict(words=lower,fees=fees[:],units=units,price_round=step)
        if step+1 == rounds:
            break
        # This is only a candidate generator. The bound is checked on the new actual integer prices.
        amount = max(1,units//(4+2*step))
        for i,counts in enumerate(live):
            eligible = [g for g,n in enumerate(counts) if n]
            if len(eligible) < 2 or i in c.free:
                continue
            def ratio(g):
                return used[i][g]/counts[g]
            hi = max(eligible,key=ratio)
            lo = min((g for g in eligible if share[i][g]),key=ratio)
            if used[i][lo]*counts[hi] < used[i][hi]*counts[lo]:
                delta = min(share[i][lo],amount)
                share[i][hi] += delta
                share[i][lo] -= delta
            require(sum(share[i]) == units and min(share[i]) >= 0, 'native date prices exceed one retained word')
    return dict(best,groups=groups,rounds=rounds,all_bounds=history_bounds,periods=which)
