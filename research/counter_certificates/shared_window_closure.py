"""Exact joint selection of valid local query plans with reusable fixed-price byte objects."""

from dataclasses import dataclass

from packed_digit_runs import require
from rank_envelope_batch import Closure


@dataclass(frozen=True, slots=True)
class Option:
    price: int
    objects: frozenset
    index: int


def exact(menus, prices):
    """Return integer optimum, selected option indices and independently auditable search counts."""
    require(all(menu for menu in menus) and all(type(p) is int and p>=0 for p in prices.values()),
            "empty proof menu or invalid shared price")
    by_index = [{o.index:o for o in menu} for menu in menus]
    require(all(len(d)==len(menu) and all(type(o.price) is int and o.price>=0 and o.objects<=prices.keys() for o in menu)
                for d,menu in zip(by_index,menus,strict=True)), "bad native local option")
    def concrete(selection):
        entries = [d[i] for d,i in zip(by_index,selection,strict=True)]
        used = set().union(*(e.objects for e in entries))
        return sum(e.price for e in entries)+sum(prices[r] for r in used)
    best = [min(menu,key=lambda o:o.price+sum(prices[r] for r in o.objects)).index for menu in menus]
    bound = concrete(best)
    explored = branches = max_irregular = 0
    pending = [(menus,frozenset())] if menus else []

    def visit(available, already_paid):
        nonlocal best,bound,explored,branches,max_irregular
        explored += 1
        must = set(already_paid)
        for menu in available:
            must.update(set.intersection(*(set(o.objects) for o in menu)))
        owners = {}
        for i,menu in enumerate(available):
            for r in set.union(*(set(o.objects) for o in menu))-must:
                owners.setdefault(r,[]).append(i)
        shared = {r for r,keys in owners.items() if len(keys)>1}
        choices = []
        for menu in available:
            trimmed = [Option(o.price+sum(prices[r] for r in o.objects-must-shared),o.objects&shared,o.index)
                       for o in menu]
            reduced = []
            for o in sorted(trimmed,key=lambda q:(q.price,len(q.objects),q.index)):
                if not any(v.objects<=o.objects for v in reduced):
                    reduced.append(o)
            choices.append(sorted(reduced,key=lambda o:(len(o.objects),tuple(sorted(o.objects)),o.price,o.index)))
        model = Closure()
        fixed = sum(prices[r] for r in must)
        levels = []
        for menu in choices:
            fixed += menu[0].price
            row = [model.node(b.price-a.price) for a,b in zip(menu,menu[1:])]
            model.arcs.extend(zip(row[1:],row))
            levels.append(row)
        unknown = set()
        for r in sorted(shared):
            uses = [tuple(r in o.objects for o in menu) for menu in choices]
            up = all(all(not a or b for a,b in zip(row,row[1:])) for row in uses)
            down = all(all(a or not b for a,b in zip(row,row[1:])) for row in uses)
            if not up and not down:
                unknown.add(r)
                continue
            if up:
                z = model.node(prices[r])
                for i,row in enumerate(uses):
                    if row[0]:
                        model.fixed.append((z,True))
                    elif any(row):
                        model.arcs.append((levels[i][row.index(True)-1],z))
            else:
                z = model.node(-prices[r])
                fixed += prices[r]
                for i,row in enumerate(uses):
                    if all(row):
                        model.fixed.append((z,False))
                    elif row[0]:
                        model.arcs.append((z,levels[i][row.index(False)-1]))
        max_irregular = max(max_irregular,len(unknown))
        minimum, side = model.solve([])
        selected = [menu[sum(side[v] for v in row)] for row,menu in zip(levels,choices,strict=True)]
        indices = [o.index for o in selected]
        price = concrete(indices)
        if price<bound:
            bound,best = price,indices
        if fixed+minimum >= bound:
            return
        unpriced = set.union(*(set(o.objects) for o in selected)) & unknown
        require(unpriced,"non-tight closure without an unpriced selected object")
        pivot = max(unpriced,key=lambda r:(prices[r],r))
        branches += 1
        excluded = [[o for o in menu if pivot not in o.objects] for menu in available]
        pending.append((available,already_paid | {pivot}))
        if all(excluded):
            pending.append((excluded,already_paid))

    while pending:
        visit(*pending.pop())
    require(concrete(best)==bound,"incorrect charged shared-object combination")
    return bound,best,dict(closures=explored,branches=branches,maximum_irregular_objects=max_irregular)
