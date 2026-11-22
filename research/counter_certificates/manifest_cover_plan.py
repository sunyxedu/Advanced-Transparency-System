"""Minimum-cost key proofs, source-frame disclosures and per-cell fallbacks, with a verifiable flow lower bound."""

from collections import deque
from dataclasses import dataclass
from bisect import bisect_left, bisect_right
from heapq import heappop, heappush

from packed_digit_runs import require


@dataclass(frozen=True)
class Plan:
    rows: frozenset
    frames: frozenset
    cells: frozenset
    price: int
    flow: tuple


def _network(rows, frames, cells, row_shared, frame_shared):
    weights = [*rows.values(), *frames.values(), *(v for v in cells.values() if v is not None),
               *(p for p,_ in row_shared), *(p for p,_ in frame_shared)]
    require(all(type(v) is int and v>=0 for v in weights), "invalid manifest proof charge")
    infinity = 1+sum(weights)
    left = {key:i+2 for i,key in enumerate(rows)}
    right = {frame:i+2+len(left) for i,frame in enumerate(frames)}
    source, sink = 0,1
    arcs = [(source,left[k],v) for k,v in rows.items()] + [(right[i],sink,v) for i,v in frames.items()]
    for (key,frame),price in cells.items():
        require(key in left and frame in right, "unknown key or frame demand")
        arcs.append((left[key],right[frame],infinity if price is None else price))
    size = 2+len(left)+len(right)
    for price, keys in row_shared:
        arcs.append((source,size,price))
        arcs.extend((size,left[k],infinity) for k in keys)
        size+=1
    for price, epochs in frame_shared:
        arcs.append((size,sink,price))
        arcs.extend((right[i],size,infinity) for i in epochs)
        size+=1
    return size,arcs,left,right


def verify(rows, frames, cells, plan, *, row_shared=(), frame_shared=()):
    size, arcs, _, _ = _network(rows,frames,cells,row_shared,frame_shared)
    require(plan.rows <= rows.keys() and plan.frames <= frames.keys()
            and plan.cells == {(k,e) for k,e in cells if k not in plan.rows and e not in plan.frames}
            and all(cells[c] is not None for c in plan.cells), "missing native or projected cell coverage")
    price = sum(rows[k] for k in plan.rows) + sum(frames[i] for i in plan.frames) + sum(cells[c] for c in plan.cells)
    price += sum(p for p,keys in row_shared if not plan.rows.isdisjoint(keys))
    price += sum(p for p,epochs in frame_shared if not plan.frames.isdisjoint(epochs))
    require(len(plan.flow)==len(arcs) and price==plan.price, "supplied source-cover cost differs")
    balance = [0]*size
    for (a,b,capacity),f in zip(arcs,plan.flow,strict=True):
        require(type(f) is int and 0<=f<=capacity, "invalid lower-bound flow")
        balance[a]-=f
        balance[b]+=f
    require(balance[:2]==[-price,price] and not any(balance[2:]), "flow lower bound does not meet cover")
    return price


def solve(rows, frames, cells, *, row_shared=(), frame_shared=()):
    """Integer Edmonds–Karp; the certificate does not require trusting the optimizer."""
    size, arcs, left, right = _network(rows,frames,cells,row_shared,frame_shared)
    total,parent,flow=_maxflow(size,arcs)
    keys=frozenset(k for k,v in left.items() if v not in parent)
    epochs=frozenset(e for e,v in right.items() if v in parent)
    local=frozenset((k,e) for k,e in cells if k not in keys and e not in epochs)
    plan=Plan(keys,epochs,local,total,flow)
    verify(rows,frames,cells,plan,row_shared=row_shared,frame_shared=frame_shared)
    return plan


def _maxflow(size, arcs):
    graph = [[] for _ in range(size)]
    residual = []
    for a,b,c in arcs:
        edge = len(residual)
        graph[a].append((b,edge))
        graph[b].append((a,edge+1))
        residual.extend((c,0))
    total=0
    while True:
        parent={0:None}
        q=deque([0])
        while q and 1 not in parent:
            a=q.popleft()
            for b,e in graph[a]:
                if residual[e] and b not in parent:
                    parent[b]=(a,e)
                    q.append(b)
        if 1 not in parent:
            break
        b, path=1,[]
        while b:
            b,e=parent[b]
            path.append(e)
        delta=min(residual[e] for e in path)
        for e in path:
            residual[e]-=delta
            residual[e^1]+=delta
        total+=delta
    return total,parent,tuple(residual[2*i+1] for i in range(len(arcs)))


@dataclass(frozen=True)
class LevelPlan:
    rows: dict
    frames: dict
    cells: frozenset
    price: int
    flow: tuple


def _levels(rows, frames, cells):
    # A stronger alternative may cost less. Charge the cheapest real object that
    # attains each depth, and recover its actual public grade after the cut.
    arcs,levels,objects=[],{},{}
    n=2
    for side,curves in enumerate((rows,frames)):
        for label,curve in curves.items():
            require(curve and curve[0]==0 and all(type(c) is int and c>=0 for c in curve),
                    "invalid nested proof prices")
            choices=list(range(len(curve)))
            for j in range(len(curve)-2,-1,-1):
                if curve[choices[j+1]]<curve[j]:
                    choices[j]=choices[j+1]
            slots=[None]
            for j in range(1,len(curve)):
                price=curve[choices[j]]-curve[choices[j-1]]
                arcs.append((0,n,price) if side==0 else (n,1,price))
                if j>1:
                    arcs.append((slots[-1],n,None) if side==0 else (n,slots[-1],None))
                slots.append(n)
                n+=1
            levels[side,label]=slots
            objects[side,label]=choices
    for (k,e),(r,s,price) in cells.items():
        require((0,k) in levels and (1,e) in levels and 0<r<len(levels[0,k]) and 0<s<len(levels[1,e])
                and (price is None or type(price) is int and price>=0), "invalid nested coverage demand")
        arcs.append((levels[0,k][r],levels[1,e][s],price))
    infinity=1+sum(c for _,_,c in arcs if c is not None)
    return n,[(a,b,infinity if c is None else c) for a,b,c in arcs],levels,objects


def verify_levels(rows,frames,cells,plan):
    size,arcs,_,_=_levels(rows,frames,cells)
    require(plan.rows.keys()==rows.keys() and plan.frames.keys()==frames.keys(), "missing nested proof selection")
    require(all(type(j) is int and 0<=j<len(rows[k]) for k,j in plan.rows.items())
            and all(type(j) is int and 0<=j<len(frames[e]) for e,j in plan.frames.items()), "unknown proof level")
    missing=frozenset((k,e) for (k,e),(a,b,_) in cells.items() if plan.rows[k]<a and plan.frames[e]<b)
    require(missing==plan.cells and all(cells[t][2] is not None for t in missing), "unproved required native cell")
    price=sum(rows[k][j] for k,j in plan.rows.items())+sum(frames[e][j] for e,j in plan.frames.items())
    price+=sum(cells[t][2] for t in missing)
    require(price==plan.price and len(arcs)==len(plan.flow), "incorrect nested primal price")
    balance=[0]*size
    for (a,b,cap),f in zip(arcs,plan.flow,strict=True):
        require(type(f) is int and 0<=f<=cap, "invalid nested flow capacity")
        balance[a]-=f
        balance[b]+=f
    require(balance[:2]==[-price,price] and not any(balance[2:]), "nested optimum lower bound differs")
    return price


def nested(rows,frames,cells):
    """One exact cut for per-key and per-frame chains of nested authentication options."""
    size,arcs,levels,objects=_levels(rows,frames,cells)
    total,side,flow=_maxflow(size,arcs)
    def selected(kind,curves):
        result={}
        for label in curves:
            selected_grade=max((j for j,node in enumerate(levels[kind,label][1:],1)
                                if (node in side)==bool(kind)),default=0)
            result[label]=objects[kind,label][selected_grade]
        return result
    keys,epochs=selected(0,rows),selected(1,frames)
    missing=frozenset((k,e) for (k,e),(a,b,_) in cells.items() if keys[k]<a and epochs[e]<b)
    plan=LevelPlan(keys,epochs,missing,total,flow)
    verify_levels(rows,frames,cells,plan)
    return plan


def intervals(points, spans):
    """Minimum weight intervals covering the sorted residual epoch demands of one key."""
    require(all(a<b for a,b in zip(points,points[1:])), "unordered temporal demands")
    starts=[[] for _ in points]
    for i,(lo,hi,cost) in enumerate(spans):
        require(lo<=hi and type(cost) is int and cost>=0,"invalid temporal proof interval")
        a,b=bisect_left(points,lo),bisect_right(points,hi)
        if a<b:
            starts[a].append((b,i,cost))
    queue=[]
    prices=[0]
    back=[]
    for j, options in enumerate(starts):
        for b,i,cost in options:
            heappush(queue,(prices[j]+cost,b,i,j))
        while queue and queue[0][1]<=j:
            heappop(queue)
        require(queue,"uncovered original temporal demand")
        price,_,option,previous=queue[0]
        prices.append(price)
        back.append((previous,option))
    chosen,stop=[],len(points)
    while stop:
        stop,option=back[stop-1]
        chosen.append(option)
    return prices[-1],tuple(reversed(chosen))


def round_fractional(points, prices, bands, column_mass, band_mass, dual):
    """Check an exact rational LP certificate and round it to a factor-two temporal cover."""
    from fractions import Fraction
    def mass(value):
        require(type(value) is int or isinstance(value,Fraction), "use exact rational weights")
        return Fraction(value)
    cells={(k,e) for k,demand in points.items() for e in demand}
    require(set(prices)==set(column_mass) and set(bands)==set(band_mass)==set(points)
            and set(dual)==cells and all(e in prices for _,e in cells)
            and all(mass(v)>=0 for v in dual.values()),
            "incorrect fractional source layout")
    fractional=0
    selected=set()
    for e,price in prices.items():
        y=mass(column_mass[e])
        require(0<=y<=1 and type(price) is int and price>=0
                and sum(mass(dual[k,e]) for k in points if (k,e) in cells)<=price,
                "invalid source-column LP certificate")
        fractional+=price*y
        if 2*y>=1:
            selected.add(e)
    chosen={}
    for k,demand in points.items():
        require(len(band_mass[k])==len(bands[k]) and all(a<b for a,b in zip(demand,demand[1:])),
                "incorrect temporal LP values or demand order")
        weights=[mass(x) for x in band_mass[k]]
        for (a,b,c),x in zip(bands[k],weights):
            require(a<=b and type(c) is int and c>=0 and 0<=x<=1
                    and sum(mass(dual[k,e]) for e in demand if a<=e<=b)<=c,
                    "infeasible lower-bound temporal weights")
            fractional+=x*c
        for e in demand:
            require(mass(column_mass[e])+sum(x for x,(a,b,_) in zip(weights,bands[k]) if a<=e<=b)>=1,
                    "uncovered fractional demand")
        _,chosen[k]=intervals([e for e in demand if e not in selected],bands[k])
    actual=sum(prices[e] for e in selected)+sum(bands[k][j][2] for k,ids in chosen.items() for j in ids)
    require(sum(map(mass,dual.values()))==fractional and actual<=2*fractional,
            "fractional proof bound or integral rounding failed")
    return fractional,actual,frozenset(selected),chosen
