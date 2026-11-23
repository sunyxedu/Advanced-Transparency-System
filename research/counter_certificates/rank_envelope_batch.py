"""Joint historical reads from authenticated ordered postings and their covering original RFC tree."""

from bisect import bisect_left, bisect_right
from collections import deque
from dataclasses import dataclass
from struct import pack

from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
import nested_postings as hist
from packed_digit_runs import require
from rank_page_cover import split_size
from vindex_history import digest, uint


class Windows:
    def __init__(self, ranges):
        union = []
        for lo, hi in sorted(ranges):
            if lo < hi:
                if union and lo <= union[-1][1]:
                    union[-1] = union[-1][0], max(union[-1][1], hi)
                else:
                    union.append((lo,hi))
        self.starts = [a for a, _ in union]
        self.ends = [b for _, b in union]
        self.prefix = [0]
        for a,b in union:
            self.prefix.append(self.prefix[-1]+b-a)

    def rank(self, t):
        j = bisect_right(self.ends,t)
        return self.prefix[j] + (max(0,t-self.starts[j]) if j<len(self.starts) else 0)

    def count(self, a, b):
        return self.rank(b)-self.rank(a) if a<b else 0

    def latest(self, lo, hi):
        j=bisect_left(self.starts,hi)-1
        if j>=0:
            p=min(hi,self.ends[j])-1
            if p>=lo:
                return p
        return None

    def overlap(self, lo, hi):
        j=bisect_right(self.ends,lo)
        while j<len(self.starts) and self.starts[j]<hi:
            yield max(lo,self.starts[j]),min(hi,self.ends[j])
            j+=1


def batch_positions(roots, requests):
    """Report the union of answers by rank, visiting repeated result ranges only once."""
    starts = [node.ref.first for node in roots]
    offsets = [0]
    for node in roots:
        offsets.append(offsets[-1] + node.ref.count)

    def rank(position):
        j = bisect_left(starts, position) - 1
        if j < 0:
            return 0
        node, base = roots[j], offsets[j]
        while True:
            ref = node.ref
            if position <= ref.first:
                return base
            if position > ref.last:
                return base + ref.count
            if ref.count == ref.last - ref.first + 1:
                return base + position - ref.first
            if ref.count == 2:
                return base + 1
            left, right = node.children
            if position <= left.ref.last:
                node = left
            else:
                node = right
                base += left.ref.count

    ranges = set()
    ranks = {}
    for size, lo, hi, last in requests:
        require(uint(size) and uint(lo) and uint(hi) and lo <= hi <= size and type(last) is bool,
                "invalid original time window")
        if lo == hi:
            continue
        for endpoint in (lo, hi):
            if endpoint not in ranks:
                ranks[endpoint] = rank(endpoint)
        a, b = ranks[lo], ranks[hi]
        if a < b:
            ranges.add((b-1 if last else a, b))

    spans = Windows(ranges)
    result = []
    for a, b in zip(spans.starts, spans.ends):
        j = bisect_right(offsets, a) - 1
        while offsets[j] < b:
            todo = [(roots[j], offsets[j])]
            while todo:
                node, base = todo.pop()
                ref = node.ref
                lo, hi = max(a-base, 0), min(b-base, ref.count)
                if lo >= hi:
                    continue
                if ref.count == ref.last - ref.first + 1:
                    result.extend(range(ref.first+lo, ref.first+hi))
                else:
                    left, right = node.children
                    todo.extend(((right, base+left.ref.count), (left, base)))
            j += 1
    return tuple(result)


class Demand:
    def __init__(self, requests, positions, pins):
        self.positions = tuple(positions)
        require(all(uint(p) for p in positions) and all(a<b for a,b in zip(positions,positions[1:])),
                "unordered claimed key positions")
        ranges = []
        for size,lo,hi,last in requests:
            require(uint(size) and size in pins and uint(lo) and uint(hi) and lo<=hi<=size and type(last) is bool,
                    "unbound original cutoff or invalid window")
            i = bisect_left(positions, hi)-1
            start = positions[i] if last and i>=0 and positions[i]>=lo else lo
            ranges.append((start,hi))
        self.windows = Windows(ranges)
        require(all(self.windows.count(p,p+1) for p in positions),"unrequested claimed row")

    def uncertain(self, r):
        return (2 < r.count < r.last-r.first+1 and
                self.windows.count(r.first+1,r.last) != 0)

    def stopped(self, r):
        require(not self.uncertain(r),"ambiguous historical membership hidden")
        i = bisect_left(self.positions, r.first)
        j = bisect_right(self.positions, r.last)
        if r.count == r.last-r.first+1:
            expected = self.windows.count(r.first, r.last+1)
        else:
            expected = 0
            for p in (r.first,r.last):
                if self.windows.count(p,p+1):
                    slot = bisect_left(self.positions,p,i,j)
                    require(slot<j and self.positions[slot]==p,"omitted authenticated endpoint")
                    expected += 1
        require(j-i==expected,"incorrect claimed occurrence range")
        return expected


def _params(n, pins):
    require(uint(n) and n in pins and all(uint(t) and t<=n and digest(d) for t,d in pins.items())
            and (0 not in pins or pins[0]==TreeHash.empty),"invalid original pinned roots")
    return tuple(sorted(t for t in pins if 0<t<n))


def _overlap(sorted_values, lo, hi):
    j = bisect_left(sorted_values,lo)
    return j < len(sorted_values) and sorted_values[j] < hi


def _stamp(r):
    return (b"\x00"+pack(">Q",r.first)+r.root if r.count==1 else b"\x01"+r.encode())


@dataclass(frozen=True)
class Tariff:
    byte: int = 1
    hash: int = 0

    def __post_init__(self):
        require(type(self.byte) is int and type(self.hash) is int and min(self.byte,self.hash)>=0
                and self.byte+self.hash>0,"invalid proof tariff")


class Closure:
    """Binary minimum cost closure. An arc (a,b) enforces a=1 implies b=1."""
    def __init__(self):
        self.costs = []
        self.arcs = []
        self.fixed = []

    def node(self, price):
        self.costs.append(price)
        return len(self.costs)-1

    def solve(self, extra, costs=None):
        costs=self.costs if costs is None else costs
        n = len(costs)
        s,t = n,n+1
        graph = [[] for _ in range(n+2)]
        inf = sum(abs(x) for x in costs)+1

        def edge(a,b,c):
            if c:
                graph[a].append([b,c,len(graph[b])])
                graph[b].append([a,0,len(graph[a])-1])

        for v,cost in enumerate(costs):
            if cost<0:
                edge(s,v,-cost)
            else:
                edge(v,t,cost)
        for a,b in (*self.arcs,*extra):
            edge(a,b,inf)
        for v,state in self.fixed:
            edge(s,v,inf) if state else edge(v,t,inf)

        # FIFO push-relabel retains arbitrary-precision costs and avoids recursion on the residual graph.
        height, flow, cursor = [0]*(n+2),[0]*(n+2),[0]*(n+2)
        height[s] = n+2
        active = deque()

        def push(v,e,amount):
            u,_,rev = e
            if u<n and not flow[u]:
                active.append(u)
            flow[v] -= amount
            flow[u] += amount
            e[1] -= amount
            graph[u][rev][1] += amount

        for e in graph[s]:
            if e[1]:
                push(s,e,e[1])
        while active:
            v = active.popleft()
            while flow[v]:
                if cursor[v]==len(graph[v]):
                    height[v] = 1 + min(height[u] for u,c,_ in graph[v] if c)
                    cursor[v] = 0
                else:
                    e = graph[v][cursor[v]]
                    if e[1] and height[v]==height[e[0]]+1:
                        push(v,e,min(flow[v],e[1]))
                    else:
                        cursor[v] += 1
        # The largest minimum source side also selects zero-marginal raw leaves.
        seen = {t}
        queue = deque([t])
        while queue:
            v = queue.popleft()
            for u,_,rev in graph[v]:
                if graph[u][rev][1] and u not in seen:
                    seen.add(u)
                    queue.append(u)
        chosen = [i not in seen for i in range(n)]
        value = sum(c for c,x in zip(costs,chosen) if x)
        assert value == flow[t] + sum(min(0,c) for c in costs)
        return value, chosen


def _price_bound(model,extra,groups):
    """Floating LP suggests prices only. An integer min-cut certifies the returned lower bound."""
    import numpy as np
    from scipy.optimize import linprog
    from scipy.sparse import coo_matrix

    row,col,coefs,limits=[],[],[],[]
    def add(terms,limit):
        for v,c in terms:
            row.append(len(limits)); col.append(v); coefs.append(c)
        limits.append(limit)

    for a,b in (*model.arcs,*extra):
        add(((a,1),(b,-1)),0)
    for r,owners in groups:
        add([*((v,1) for v in owners),(r,-1)],len(owners)-1)
    bounds=[(0,1)]*len(model.costs)
    for v,f in model.fixed:
        bounds[v]=(int(f),int(f))
    matrix=coo_matrix((coefs,(row,col)),shape=(len(limits),len(bounds))).tocsr()
    solution=linprog(model.costs,A_ub=matrix,b_ub=limits,bounds=bounds,method="highs")
    if not solution.success:
        return None
    scale=1<<20
    costs=[c*scale for c in model.costs]
    offset=0
    for mu,(r,owners) in zip(solution.ineqlin.marginals[-len(groups):],groups,strict=True):
        if not np.isfinite(mu):
            return None
        price=max(0,int(-float(mu)*scale))
        costs[r]-=price
        offset-=(len(owners)-1)*price
        for v in owners:
            costs[v]+=price
    value,selected=model.solve(extra,costs)
    bound=-((-(value+offset))//scale)
    candidates=[selected,list(solution.x>=.5)]
    return bound,candidates


def _prepare(forests, requests, claimed, pins, n, extra_cuts=()):
    cuts = _params(n,pins)
    require(all(uint(t) and 0<t<=n for t in extra_cuts),"invalid original interval boundary")
    cuts=tuple(sorted(set(cuts).union(t for t in extra_cuts if t<n)))
    keys = tuple(sorted(requests))
    require(set(keys)==set(forests)==set(claimed) and all(type(k) is bytes for k in keys),
            "inconsistent queried key roots")
    demands = {k:Demand(requests[k],claimed[k],pins) for k in keys}
    wanted = tuple(sorted({p for d in demands.values() for p in d.positions}))
    return cuts,keys,demands,wanted


def plan(forests, requests, claimed, pins, n, tariff=Tariff(), *, payload_source="mixed", prebound=(), derive_roots=False, extra_cuts=(), bulk=False, rounded=False, closure=Closure, known_raw=None):
    import rank_bulk_codec as codec
    cuts,keys,demands,wanted = _prepare(forests,requests,claimed,pins,n,extra_cuts)
    width=codec.size(n) if bulk else 8
    def stamp_size(ref):
        return len(codec.opaque(ref,width)) if bulk else len(_stamp(ref))
    model = closure()
    raw,post,options = {},{}, {p:[] for p in wanted}
    parents={}
    forced=set()
    bonuses={}
    fixed_cost = 0

    def hidden(start,width):
        return 0 if (start==0 and width in pins) or (known_raw is not None and (start,width) in known_raw) else 32

    def raw_sites(start,width,parent=None):
        mandatory = _overlap(cuts,start+1,start+width)
        if not mandatory and not _overlap(wanted,start,start+width):
            return
        if width==1:
            change = -hidden(start,width)
        else:
            l=split_size(width)
            change=hidden(start,l)+hidden(start+l,width-l)-hidden(start,width)
        idx=model.node(tariff.byte*change + tariff.hash*(width>1))
        raw[start,width]=idx
        if parent is not None:
            model.arcs.append((idx,parent))
        if mandatory:
            model.fixed.append((idx,True))
        if width>1:
            raw_sites(start,l,idx)
            raw_sites(start+l,width-l,idx)

    if n:
        raw_sites(0,n)
    for key in keys:
        d=demands[key]
        for root in forests[key]:
            todo=[(root,None,not derive_roots)]
            while todo:
                node,parent,at_root=todo.pop()
                r=node.ref
                must=d.uncertain(r)
                if not must and not _overlap(wanted,r.first,r.last+1):
                    continue
                if node.children:
                    a,b=node.children
                    delta=stamp_size(a.ref)+stamp_size(b.ref)+(0 if at_root else 1-stamp_size(r))
                else:
                    if r.first not in options:
                        continue
                    delta=0 if at_root else 1+width-stamp_size(r)
                price=tariff.byte*delta+tariff.hash
                fixed_cost += price
                idx=model.node(-price)
                # A shared physical tree can be presented under more than one key or root.
                post[key,id(root),id(node)]=idx
                if parent is not None:
                    model.arcs.append((parent,idx))
                    parents[idx]=parent
                if must:
                    model.fixed.append((idx,False))
                    forced.add(idx)
                if node.children:
                    todo.extend(((b,idx,False),(a,idx,False)))
                else:
                    options[r.first].append(idx)
            if bulk:
                def slot(node):
                    return key,id(root),id(node)
                complete={}
                for node,rebate in codec.reductions(root,lambda v:slot(v) in post,width,not derive_roots):
                    flag=model.node(rebate*tariff.byte)
                    fixed_cost-=rebate*tariff.byte
                    for child in node.children:
                        source=complete[id(child)] if child.children else post[slot(child)]
                        model.arcs.append((source,flag))
                    complete[id(node)]=flag
                    if rebate:
                        bonuses[(*slot(node),"bulk")]=flag

    for p,owners in options.items():
        # A leaf with a compulsory parent and minimum marginal cost is a safe designated owner.
        # Other owners may still open profitably. No other position requires this same atom.
        if len(owners)>1:
            cheapest=min(-model.costs[v] for v in owners)
            available=next((v for v in owners if (cheapest<=0 or not bulk or not tariff.byte)
                            and -model.costs[v]==cheapest and
                            (v not in parents or parents[v] in forced)),None)
            if available is not None:
                owners[:]=[available]
        if payload_source=="raw":
            model.fixed.append((raw[p,1],True))
        if payload_source=="posting":
            require(owners or p in prebound,"no posting opening for a returned original")
            model.fixed.append((raw[p,1],False))
        if p in prebound:
            continue
        if len(owners)==1:
            model.arcs.append((owners[0],raw[p,1]))
        elif not owners:
            model.fixed.append((raw[p,1],True))
    require(payload_source in ("raw","posting","mixed"),"unknown payload source")
    common_bytes=8+(len(wanted)+7)//8+sum(stamp_size(node.ref) if derive_roots else 1
                                       for roots in forests.values() for node in roots)
    common_hashes=len(wanted)+sum(t.bit_count()-1 for t in pins if 0<t<n)
    constant=fixed_cost+common_bytes*tariff.byte+common_hashes*tariff.hash
    if rounded:
        from rank_owner_rounding import approximate
        value,selection,stats=approximate(model,raw,post,options,wanted,prebound,constant)
        opened={a for a,i in post.items() if not selection[i]}
        opened.update(a for a,i in bonuses.items() if not selection[i])
        return (tuple(p for p in wanted if selection[raw[p,1]]),opened,
                dict(stats,score=value+constant,cuts=0,variables=len(model.costs)))
    multiple=sorted((p for p in wanted if p not in prebound and len(options[p])>1),key=lambda p:len(options[p]))
    best=choice=None
    calls=0
    todo=[()]
    while todo:
        extra=todo.pop()
        score,selected=model.solve(extra)
        calls+=1
        if best is not None and score>=best:
            continue
        missing=next((p for p in multiple if not selected[raw[p,1]] and all(selected[v] for v in options[p])),None)
        if missing is None:
            best,choice=score,selected
        else:
            if len(multiple)>=4:
                certificate=_price_bound(model,extra,[(raw[p,1],options[p]) for p in multiple])
                if certificate is not None:
                    bound,candidates=certificate
                    for x in candidates:
                        if (all(x[v]==f for v,f in model.fixed)
                            and all(not x[a] or x[b] for a,b in (*model.arcs,*extra))
                            and all(x[raw[p,1]] or any(not x[v] for v in options[p]) for p in multiple)):
                            score=sum(c for c,active in zip(model.costs,x) if active)
                            if best is None or score<best:
                                best,choice=score,x
                    if best is not None and bound>=best:
                        continue
            todo.extend((*extra,(v,raw[missing,1])) for v in options[missing])
    assert choice is not None
    raw_positions=tuple(p for p in wanted if choice[raw[p,1]])
    opened={a for a,i in post.items() if not choice[i]}
    opened.update(a for a,i in bonuses.items() if not choice[i])
    return raw_positions,opened,dict(score=best+constant,
                                     cuts=calls,variables=len(model.costs))


def _raw_frontier(n, cuts, selected):
    stack=[(0,n)] if n else []
    while stack:
        start,width=stack.pop()
        if width>1 and (_overlap(cuts,start+1,start+width) or _overlap(selected,start,start+width)):
            left=split_size(width)
            stack.extend(((start+left,width-left),(start,left)))
        else:
            yield start,width


def _raw_packet(cut, cuts, selected, pins, output, known=None):
    points=set(selected)
    for start,width in _raw_frontier(cut.n,cuts,selected):
        if width==1 and start in points:
            continue
        if (start or width not in pins) and (known is None or (start,width) not in known):
            output.extend(cut.subroot(start,width))


def layout_splits(n,heads):
    """One last-peak boundary suffices to expose every peak of a ragged terminal head."""
    layouts=[layout for size,layout,_ in heads if size==n]
    if not layouts or n.bit_count()<=1:
        return ()
    peaks=[(1<<h,h) for h in reversed(range(n.bit_length())) if n>>h & 1]
    canonical=peaks[-1][1]
    for _,left in reversed(peaks[:-1]):
        canonical=left,canonical
    if any(layout.assemble(peaks,lambda a,b:(a,b))!=canonical for layout in layouts):
        return (n & (n-1),)
    return ()


def _layouts(pins,heads):
    layouts={}
    for size, layout, expected in heads:
        require(uint(size) and size in pins and digest(expected),"alternate head needs its original time pin")
        if size:
            layouts.setdefault(size,[]).append((layout,expected))
        else:
            require(expected==TreeHash.empty,"different empty alternate root")
    return layouts


def _layout_folds(peaks,heads,join):
    # Numeric expression identifiers make the tariff independent of accidentally equal hash bytes.
    atoms=[(width,(i,value)) for i,(width,value) in enumerate(peaks)]
    cache={}
    def combine(a,b):
        key=a[0],b[0]
        if key not in cache:
            cache[key]=len(atoms)+len(cache),join(a[1],b[1])
        return cache[key]
    canonical=atoms[-1][1]
    for _,left in reversed(atoms[:-1]):
        canonical=combine(left,canonical)
    other=[layout.assemble(atoms,combine)[1] for layout,_ in heads]
    return canonical[1],other,len(cache)-(len(atoms)-1)


def layout_hashes(pins,heads):
    extra=0
    for size,group in _layouts(pins,heads).items():
        peaks=[(1<<h,None) for h in reversed(range(size.bit_length())) if size>>h & 1]
        extra+=_layout_folds(peaks,group,lambda _a,_b:None)[2]
    return extra


def _read_raw(n,cuts,selected,pins,leaves,reader,observe=None,heads=(),known=None):
    layouts=_layouts(pins,heads)
    if n in layouts and not layout_splits(n,heads):
        require(all(expected==pins[n] for _,expected in layouts.pop(n)),"different canonical terminal head")
    if not n:
        return 0
    points=set(selected)
    stack=[]
    hashes=0
    def join(a,b):
        nonlocal hashes
        hashes+=1
        return TreeHash.join(a,b)
    for start,width in _raw_frontier(n,cuts,selected):
        end=start+width
        if width==1 and start in points:
            node=leaves[start]
        elif start==0 and width in pins:
            node=pins[width]
            if known is not None and (start,width) in known:
                require(known[start,width]==node,"local original raw cell disagrees with the requested prefix")
        elif known is not None and (start,width) in known:
            node=known[start,width]
            require(digest(node),"malformed local original raw cell")
        else:
            node=reader.take(32)
        if observe is not None:
            observe(start,width,node)
        if width.bit_count()!=1:
            require(end==n,"ragged interior raw frontier")
            require(end not in layouts,"missing native terminal peaks for alternate root")
            for _,left in reversed(stack):
                node=join(left,node)
            require(node==pins[n],"wrong original covering root")
            return hashes
        while stack and stack[-1][0]==width:
            node=join(stack.pop()[1],node)
            width*=2
            if observe is not None:
                observe(end-width,width,node)
        stack.append((width,node))
        if end in pins:
            # At a strict old cut, these are already its exact maximal perfect native peaks.
            if end in layouts:
                group=layouts[end]
                value,others,_=_layout_folds(stack,group,join)
                require(all(got==expected for got,(_,expected) in zip(others,group,strict=True)),
                        "different alternate historical root")
            else:
                value=node
                for j in range(len(stack)-2,-1,-1):
                    value=join(stack[j][1],value)
            require(value==pins[end],"different original historical root")
    return hashes


def encode(cut,forests,requests,claimed,pins,records,tariff=Tariff(),*,choice=None):
    """Return a self-contained answer packet; directory and source evidence supply the trusted input roots."""
    n=cut.n
    cuts,keys,demands,wanted=_prepare(forests,requests,claimed,pins,n)
    if choice is None:
        selected,opened,stats=plan(forests,requests,claimed,pins,n,tariff)
    else:
        selected,opened=choice
        stats={}
    selected_set=set(selected)
    out=bytearray(b"RBjoint1")
    for k in keys:
        pos=demands[k].positions
        out.extend(pack(">I",len(pos)))
        for p in pos:
            out.extend(pack(">Q",p))
    for p in wanted:
        raw=records[p]
        out.extend(pack(">I",len(raw))+raw)
    fixed_table_bytes=len(out)-8
    bitmap=bytearray((len(wanted)+7)//8)
    for j,p in enumerate(wanted):
        if p in selected_set:
            bitmap[j//8] |= 1 << (j%8)
    out.extend(bitmap)
    _raw_packet(cut,cuts,selected,pins,out)
    _post_packet(forests,keys,opened,out)
    stats.update(bytes=len(out),table_bytes=fixed_table_bytes,raw_openings=len(selected))
    return bytes(out),stats


def _post_packet(forests,keys,opened,out,*,derive_roots=False,bulk_width=0):
    if bulk_width:
        import rank_bulk_codec as codec
    for k in keys:
        for root in forests[k]:
            stack=[(root,not derive_roots)]
            while stack:
                node,top=stack.pop()
                if (k,id(root),id(node)) not in opened:
                    out.extend(b"\x00" if top else codec.opaque(node.ref,bulk_width) if bulk_width else _stamp(node.ref))
                elif bulk_width and (k,id(root),id(node),"bulk") in opened:
                    out.extend(codec.bulk_wire(node,bulk_width,top))
                elif node.children is None:
                    out.append(2)
                    if not top:
                        out.extend(node.ref.first.to_bytes(bulk_width or 8,"big"))
                else:
                    out.append(3)
                    left,right=node.children
                    stack.extend(((right,False),(left,False)))


def read(n,forests,requests,pins,packet):
    """Validate the complete batch against certified source posting refs and the caller's genuine raw pins."""
    reader=Reader(packet)
    require(reader.take(8)==b"RBjoint1","wrong historical batch format")
    keys=sorted(requests)
    claimed={}
    for k in keys:
        count=reader.number(4)
        require(count<=n and count<=(len(packet)-reader.at)//8,"oversized historical answer")
        claimed[k]=tuple(reader.number(8) for _ in range(count))
    cuts,keys,demands,wanted=_prepare(forests,requests,claimed,pins,n)
    raw={p:reader.take(reader.number(4)) for p in wanted}
    leaves={p:TreeHash.leaf(data) for p,data in raw.items()}
    table_bytes=reader.at-8
    bits=reader.take((len(wanted)+7)//8)
    if len(wanted)%8:
        require(bits[-1] < 1 << (len(wanted)%8),"noncanonical raw selection")
    selected=tuple(p for j,p in enumerate(wanted) if bits[j//8]>>(j%8)&1)
    hashes=len(leaves)+_read_raw(n,cuts,selected,pins,leaves,reader)
    bound=set(selected)
    for key in keys:
        roots=forests[key]
        d=demands[key]
        hits=0
        prev=-1
        for expected in roots:
            expected.encode()
            require(prev < expected.first <= expected.last < n,"invalid covering posting forest")
            prev=expected.last
            work=[True]
            refs=[]
            while work:
                top=work.pop()
                if top is None:
                    right=refs.pop()
                    refs[-1]=hist.join(refs[-1],right)
                    hashes+=1
                    continue
                tag=reader.number(1)
                if tag==3:
                    work.extend((None,False,False))
                    continue
                if tag==2:
                    p=expected.first if top else reader.number(8)
                    require(p in leaves,"unreturned raw payload leaf")
                    r=hist.atom(p,leaves[p])
                    bound.add(p)
                    hashes+=1
                elif top:
                    require(tag==0,"bad certified root opening")
                    r=expected
                elif tag==0:
                    p=reader.number(8)
                    r=hist.Ref(p,p,1,reader.take(32))
                else:
                    require(tag==1,"unknown historical subtree")
                    r=hist.Ref(reader.number(8),reader.number(8),reader.number(8),reader.take(32))
                    require(r.count>1,"noncanonical singleton")
                r.encode()
                hits+=d.stopped(r)
                refs.append(r)
            require(refs==[expected],"incorrect certified key history")
        require(hits==len(d.positions),"unsubstantiated historical response")
    reader.done()
    require(len(bound)==len(wanted),"unauthenticated raw payload")
    answers={}
    for k in keys:
        pos=claimed[k]
        for size,lo,hi,last in requests[k]:
            a,b=bisect_left(pos,lo),bisect_left(pos,hi)
            if last:
                a=max(a,b-1)
            answers[k,size,lo,hi,last]=tuple((p,raw[p]) for p in pos[a:b])
    return answers,dict(bytes=len(packet),table_bytes=table_bytes,hashes=hashes,raw_openings=len(selected))
