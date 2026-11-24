"""Disjoint-lifetime lower certificates for unrestricted native literal placement at every old cut."""

from functools import cache
from math import lcm

from native_bounded_cache import PRIMITIVE, combine
from packed_digit_runs import require


class Certificate:
    def __init__(self, history, budget):
        self.pairs = history.pairs
        self.j = len(self.pairs)
        self.n = history.epochs
        self.roots = [r-1 for r in history.root_ids]
        self.budget = budget
        self.birth, self.end = [0]*self.j, [0]*self.j
        for site,start in enumerate(history.branch_starts):
            dates = history.site_epochs[site]
            for v, (lo,after) in enumerate(zip(dates,[*dates[1:],self.n+1],strict=True),start):
                self.birth[v], self.end[v] = lo,after-1
        children = {v for row in self.pairs for v in row if v < self.j}
        self.free = children.intersection(self.roots)
        for i,row in enumerate(self.pairs):
            for child in row:
                require(child >= self.j or self.birth[child] <= self.birth[i] <= self.end[i] <= self.end[child],
                        'native child lifetime does not contain the parent version')
        self.shapes = {}
        self.fronts = [[PRIMITIVE]]
        self.price = [0]

    def shape(self, left, right, free):
        if left > right:
            left,right = right,left
        key = left,right,free
        if key not in self.shapes:
            f = combine(self.fronts[left],self.fronts[right],self.budget,False)
            if free:
                # A previously issued root available by assumption makes only its own native head free.
                by_query = {}
                for s in f:
                    if s.q not in by_query or by_query[s.q].words > s.words:
                        by_query[s.q] = s._replace(r=0)
                f = []
                for q in sorted(by_query):
                    if not f or by_query[q].words < f[-1].words:
                        f.append(by_query[q])
            self.shapes[key] = len(self.fronts)
            self.fronts.append(f)
            self.price.append(min(s.words for s in f))
        return self.shapes[key]

    def evaluate(self, order):
        require(sorted(order) == list(range(1,self.n+1)), 'not an original release permutation')
        rank = [0]*self.n
        for i,e in enumerate(order):
            rank[e-1] = i
        levels = [rank]
        width = 1
        while 2*width <= self.n:
            entries = levels[-1]
            levels.append([min(a,b) for a,b in zip(entries,entries[width:])])
            width *= 2
        @cache
        def owner(lo, hi):
            k = (hi-lo+1).bit_length()-1
            return order[min(levels[k][lo-1],levels[k][hi-(1 << k)])]
        assigned = [owner(a,b) for a,b in zip(self.birth,self.end,strict=True)]
        shape = [0]*(self.j+1)
        for i in reversed(range(self.j)):
            a,b = self.pairs[i]
            x = shape[a] if a < self.j and assigned[a] == assigned[i] else 0
            y = shape[b] if b < self.j and assigned[b] == assigned[i] else 0
            shape[i] = self.shape(x,y,i in self.free)
        fees = []
        for e in range(1,self.n+1):
            v = self.roots[e]
            fees.append(self.price[shape[v]] if 0 <= v < self.j and assigned[v] == e else 0)
        return sum(fees),fees

    def best_order(self):
        """Exact among all common priorities. The scorer shares identical restricted-subtree shapes."""
        best, pivot = {}, {}
        for length in range(1,self.n+1):
            for lo in range(1,self.n+2-length):
                hi = lo+length-1
                shape = [0]*(self.j+1)
                for i in reversed(range(self.j)):
                    if self.birth[i] >= lo and self.end[i] <= hi:
                        a,b = self.pairs[i]
                        shape[i] = self.shape(shape[min(a,self.j)],shape[min(b,self.j)],i in self.free)
                def cost(e):
                    u = self.roots[e]
                    center = self.price[shape[u]] if 0 <= u < self.j else 0
                    return best.get((lo,e-1),0)+center+best.get((e+1,hi),0)
                m = max(range(lo,hi+1),key=cost)
                best[lo,hi],pivot[lo,hi] = cost(m),m
        order = []
        todo = [(1,self.n)]
        while todo:
            l,r = todo.pop()
            if l <= r:
                m = pivot[l,r]
                order.append(m)
                todo.extend(((m+1,r),(l,m-1)))
        require(self.evaluate(order)[0] == best.get((1,self.n),0), 'selected priority does not attain lower bound')
        return order

    def fractional(self, order):
        """Split one unit exactly between active epochs. Every printed date fee is an exact weighted minimum."""
        scale = lcm(*range(1,self.n+1))
        @cache
        def solve(left, right, price):
            return tuple(combine(left,right,self.budget,False,head_price=price))
        fees = {'uniform':[], 'half_best_priority':[]}
        rank = {e:i for i,e in enumerate(order)}
        @cache
        def allocated(lo, hi):
            return min(range(lo,hi+1),key=rank.__getitem__)
        for e in range(1,self.n+1):
            for phase in fees:
                dp = {}
                root = self.roots[e]
                stack = [(root,False)] if 0 <= root < self.j else []
                while stack:
                    v,ready = stack.pop()
                    if v in dp:
                        continue
                    a,b = self.pairs[v]
                    if not ready:
                        stack.append((v,True))
                        stack.extend((c,False) for c in (a,b) if c < self.j)
                        continue
                    lo,hi = self.birth[v],self.end[v]
                    price = scale//(hi-lo+1)
                    if phase == 'half_best_priority' and allocated(lo,hi) == e:
                        price += scale
                    if v in self.free:
                        price = 0
                    x = dp[a] if a < self.j else (PRIMITIVE,)
                    y = dp[b] if b < self.j else (PRIMITIVE,)
                    dp[v] = solve(x,y,price)
                fees[phase].append(min((s.words for s in dp[root]),default=0) if root in dp else 0)
        result = {}
        for name, cost in fees.items():
            units = scale*(2 if name == 'half_best_priority' else 1)
            result[name] = dict(units=units, fees=cost, words=(sum(cost)+units-1)//units)
        return result

    def uniform(self):
        """Every immutable subtree has the same local weighted problem throughout its entire life."""
        lengths = [b-a+1 for a,b in zip(self.birth,self.end,strict=True)]
        scale = lcm(*set(lengths))
        forms, ids = {}, [0]*(self.j+1)
        tables, prices = [[PRIMITIVE]], [0]
        for v in reversed(range(self.j)):
            i,j = (ids[min(c,self.j)] for c in self.pairs[v])
            weight = 0 if v in self.free else scale//lengths[v]
            key = min(i,j),max(i,j),weight
            if key not in forms:
                forms[key] = len(tables)
                states = combine(tables[i],tables[j],self.budget,False,head_price=weight)
                tables.append(states)
                prices.append(min(s.words for s in states))
            ids[v] = forms[key]
        fees = [prices[ids[r]] if 0 <= r < self.j else 0 for r in self.roots[1:]]
        return dict(units=scale,fees=fees,words=(sum(fees)+scale-1)//scale,weighted_shapes=len(forms))


def certify(history, budget):
    c = Certificate(history,budget)
    direct = list(range(1,c.n+1))
    orders = {'chronological':direct, 'reverse':direct[::-1]}
    order, todo = [], [(1,c.n)]
    while todo:
        lo,hi = todo.pop()
        if lo <= hi:
            m = (lo+hi)//2
            order.append(m)
            todo.extend(((m+1,hi),(lo,m-1)))
    orders['balanced'] = order
    if c.n <= 12:
        orders['exact_priority'] = c.best_order()
    results = {}
    for name, order in orders.items():
        bound, fees = c.evaluate(order)
        results[name] = dict(words=bound,order=order,fees=fees)
    uniform = c.uniform()
    rational = c.fractional(orders['exact_priority']) if 'exact_priority' in orders else {}
    if rational:
        reference = rational['uniform']
        require(all(x*uniform['units'] == y*reference['units'] for x,y in zip(reference['fees'],uniform['fees'],strict=True)),
                'shared immutable tariff and separate snapshot optima differ')
    rational['uniform'] = uniform
    return dict(lower=max(v['words'] for v in (*results.values(),*rational.values())),
                priorities=results, fractional=rational, shared_shapes=len(c.shapes))
