"""Price stateless raw replay and genuine fixed-price key, publication, or cell certificates jointly."""

from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from itertools import combinations

from manifest_cover_plan import _maxflow
from packed_digit_runs import require
from rank_page_cover import split_size


def _prices(values):
    return all(type(v) is int and v>=0 for v in values)


@dataclass(frozen=True)
class Tile:
    children: tuple
    blank: int
    increment: int
    forced: bool
    owner: int | None


class Raw:
    """Independent opaque/open prices, public RFC cutoffs, and optional record-level authentication."""
    def __init__(self, ends, leaf, classify, hidden, join, *, boundaries=(), authenticated=()):
        self.ends=tuple(ends)
        self.n=len(leaf)
        require(len(classify)==self.n and (self.ends[-1] if self.ends else 0)==self.n
                and all(a<b for a,b in zip((0,*self.ends),self.ends))
                and _prices((*leaf,*classify)), "invalid raw publication prices")
        self.boundaries=tuple(sorted(set(boundaries)))
        pre=tuple(sorted(set(authenticated)))
        require(all(type(x) is int and 0<x<self.n for x in self.boundaries)
                and all(type(x) is int and 0<=x<self.n for x in pre),"invalid compulsory raw opening")
        self.fenced=set(self.ends[:-1])<=set(self.boundaries)
        self.tiles={}
        def build(a,w):
            e=bisect_right(self.ends,a)
            owner=e if a+w<=self.ends[e] else None
            forced=(bisect_left(self.boundaries,a+w)>bisect_right(self.boundaries,a) or
                    bisect_left(pre,a+w)>bisect_left(pre,a))
            opaque=hidden(a,w)
            if w>1:
                l=split_size(w)
                children=((a,l),(a+l,w-l))
                step=join(a,w)
                require(_prices((opaque,step)),"invalid raw fork price")
                opened=step+sum(build(*c) for c in children)
                demanded=opened
            else:
                require(_prices((opaque,)),"invalid original hash price")
                children=()
                opened=leaf[a]
                demanded=opened+classify[a]
            blank=opened if forced else min(opaque,opened)
            self.tiles[a,w]=Tile(children,blank,demanded-blank,forced,owner)
            return blank
        self.blank=build(0,self.n) if self.n else 0
        self.separable=all(t.owner is not None or t.increment==0 for t in self.tiles.values())

    def cover(self, a, b):
        """Maximal native addresses covering [a,b)."""
        require(type(a) is type(b) is int and 0<=a<=b<=self.n,"invalid raw replay interval")
        if a==b:
            return ()
        out=[]
        def visit(v):
            x,w=v
            if x+w<=a or x>=b:
                return
            if a<=x and x+w<=b:
                out.append(v)
            else:
                for c in self.tiles[v].children:
                    visit(c)
        visit((0,self.n))
        return tuple(out)

    def cost(self, positions):
        wanted=sorted(set(positions))
        require(all(type(p) is int and 0<=p<self.n for p in wanted),"invalid classification position")
        j=0
        def extra(v):
            nonlocal j
            a,w=v
            if j==len(wanted) or wanted[j]>=a+w:
                return 0
            tile=self.tiles[v]
            if w==1:
                require(wanted[j]==a,"unordered raw replay positions")
                j+=1
            return tile.increment+sum(extra(c) for c in tile.children)
        return self.blank+(extra((0,self.n)) if wanted else 0)


@dataclass(frozen=True)
class Plan:
    price: int
    rows: frozenset
    frames: frozenset
    local: frozenset
    raw: frozenset
    dual: tuple


def _graph(raw, rows, frames, cells, fixed_frames):
    require(len(frames)==len(raw.ends) and (fixed_frames is not None or raw.separable),
            "a free publication choice needs every crossing native fork to have zero additional cost")
    require(all(v is None or _prices((v,)) for v in (*rows.values(),*frames)),
            "invalid native certificate price")
    if fixed_frames is not None:
        require(all(type(e) is int and 0<=e<len(frames) and frames[e] is not None for e in fixed_frames),
                "unavailable fixed publication certificate")
    nodes={}
    arcs=[]
    def node(v):
        if v not in nodes:
            nodes[v]=len(nodes)+2
        return nodes[v]
    def edge(a,b,c=None):
        arcs.append((a,b,c))
    for k,v in rows.items():
        edge(0,node(("key",k)),v)
    if fixed_frames is None:
        for e,v in enumerate(frames):
            edge(node(("frame",e)),1,v)
    for v,t in raw.tiles.items():
        if fixed_frames is None and t.owner is None:
            require(t.increment==0,"an optional raw charge spans two publications")
            continue
        mark,selector=node(("need",v)),node(("all",v))
        target=1 if fixed_frames is not None else node(("frame",t.owner))
        edge(mark,target,t.increment)
        if not t.children:
            edge(selector,mark)
        for c in t.children:
            edge(selector,node(("all",c)))
            edge(node(("need",c)),mark)
    for (k,e),(spans,price) in cells.items():
        require(k in rows and type(e) is int and 0<=e<len(frames) and (price is None or _prices((price,))),
                "unknown certified cell")
        lo=raw.ends[e-1] if e else 0
        require(all(lo<=a<=b<=raw.ends[e] for a,b in spans),"one raw demand crosses a publication")
        if fixed_frames is not None and e in fixed_frames:
            continue
        cell=node(("cell",k,e))
        edge(node(("key",k)),cell,price)
        for a,b in spans:
            for v in raw.cover(a,b):
                edge(cell,node(("all",v)))
    inf=1+sum(c for _,_,c in arcs if c is not None)
    return nodes,[(a,b,inf if c is None else c) for a,b,c in arcs]


def _concrete(raw, rows, frames, cells, selected_rows, selected_frames, local):
    demands=[]
    for (k,e),(spans,_) in cells.items():
        if k not in selected_rows and e not in selected_frames and (k,e) not in local:
            demands.extend(spans)
    want=set()
    end=0
    for a,b in sorted(demands):
        want.update(range(max(a,end),b))
        end=max(b,end)
    price=(raw.cost(want)+sum(rows[k] for k in selected_rows)+sum(frames[e] for e in selected_frames)
           +sum(cells[t][1] for t in local))
    return frozenset(want),price


def solve(raw, rows, frames, cells, *, fixed_frames=None):
    nodes,arcs=_graph(raw,rows,frames,cells,fixed_frames)
    value,side,flow=_maxflow(len(nodes)+2,arcs)
    active=lambda v:nodes[v] in side
    selected_rows=frozenset(k for k in rows if not active(("key",k)))
    selected_frames=(frozenset(fixed_frames) if fixed_frames is not None else
                     frozenset(e for e in range(len(frames)) if active(("frame",e))))
    local=frozenset((k,e) for k,e in cells if k not in selected_rows and e not in selected_frames
                    and not active(("cell",k,e)))
    want,price=_concrete(raw,rows,frames,cells,selected_rows,selected_frames,local)
    fixed=sum(frames[e] for e in fixed_frames) if fixed_frames is not None else 0
    require(price==raw.blank+fixed+value,"joint raw replay and certificate cut differs from its physical price")
    return Plan(price,selected_rows,selected_frames,local,want,flow)


def verify(raw, rows, frames, cells, p, *, fixed_frames=None):
    nodes,arcs=_graph(raw,rows,frames,cells,fixed_frames)
    require(p.rows<=rows.keys() and all(rows[k] is not None for k in p.rows)
            and all(type(e) is int and 0<=e<len(frames) and frames[e] is not None for e in p.frames)
            and (fixed_frames is None or p.frames==fixed_frames)
            and all(t in cells and t[0] not in p.rows and t[1] not in p.frames
                    and cells[t][1] is not None for t in p.local), "invalid primal replay choice")
    want,price=_concrete(raw,rows,frames,cells,p.rows,p.frames,p.local)
    require(want==p.raw and price==p.price and len(arcs)==len(p.dual),"incorrect replay cover cost")
    net=[0]*(len(nodes)+2)
    for (a,b,c),f in zip(arcs,p.dual,strict=True):
        require(type(f) is int and 0<=f<=c,"infeasible replay-cover dual")
        net[a]-=f
        net[b]+=f
    base=raw.blank+(sum(frames[e] for e in fixed_frames) if fixed_frames is not None else 0)
    require(net[:2]==[base-price,price-base] and not any(net[2:]),"flow price does not meet physical cover")
    return price


def unfenced(raw, rows, frames, cells):
    available=[e for e,v in enumerate(frames) if v is not None]
    return min((solve(raw,rows,frames,cells,fixed_frames=frozenset(c))
                for k in range(len(available)+1) for c in combinations(available,k)),key=lambda p:p.price)
