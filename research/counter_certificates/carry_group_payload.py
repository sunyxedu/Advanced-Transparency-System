"""Authenticate returned raw hashes against already licensed native occurrence groups and optional original raw tiles."""

from bisect import bisect_left,bisect_right
from dataclasses import dataclass
from io import BytesIO
from itertools import product
from math import prod

from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from native_reorder_tape import natural,take
import nested_postings as np
from packed_digit_runs import require
from rank_envelope_batch import Closure
from rank_page_cover import split_size
from rfc_source_batch import aligned_widths
from shared_manifest_source import stored_frame


def _key(k):
    if type(k) is bytes:
        require(len(k)==32,'wrong native route size');return int.from_bytes(k,'big')
    require(type(k) is int and 0<=k<1<<256,'invalid original route');return k


def forced(first,last,n):return n<=2 or n==last-first+1


def determined(first,last,n):
    if n==last-first+1:return range(first,last+1)
    return (first,last) if n==2 else (first,)


class Material(dict):
    def __init__(self,source):
        super().__init__();self.source=source;self.views=source.views['ordinary']
        self.raw_subroot=source.tree.at(self.views[-1].size).subroot

    def __missing__(self,item):
        key,e=item;require(0<e<len(self.views),'missing original material epoch')
        _,groups=stored_frame(self.source,e-1,self.views[e-1].size,self.views[e].size,rows=True)
        self.update(((k,e),node) for k,node in groups)
        require(item in self,'missing original native group');return self[item]


def from_material(source):return Material(source)


def manifest_cells(projection):
    return tuple((a,w,h) for m in projection.manifests for a,w,h in _cells(m))


def _cells(m):
    a=m.base
    for w,h in zip(aligned_widths(a,a+m.count),m.roots,strict=True):
        yield a,w,h;a+=w


def _material_node(value):
    if isinstance(value,np.Node):return value
    group=np.Group()
    for p,h in value:group.append(np.Node.single(p,h))
    return group.root()


def _listed(node):
    if node.children is None:
        require(node.ref.count==1,'incomplete original occurrence tree')
        yield node.ref.first
    else:
        for c in node.children:yield from _listed(c)


def _geometry(lo,hi,n,writer,reader,P,start=0):
    if forced(lo,hi,n):return determined(lo,hi,n)
    left=split_size(n);right=n-left;slack=hi-lo+1-n
    def number(bound,v):
        if writer is None:value=natural(reader) if bound else 0
        else:
            value=v
            if bound:writer.extend(varint(value))
        require(0<=value<=bound,'impossible original split slack');return value
    x=number(slack,P[start+left-1]-(lo+left-1) if writer is not None else 0) if left>1 else 0
    end=lo+left-1+x
    y=number(slack-x,P[start+left]-end-1 if writer is not None else 0) if right>1 else slack-x
    begin=end+1+y
    return (*_geometry(lo,end,left,writer,reader,P,start),*_geometry(begin,hi,right,writer,reader,P,start+left))


@dataclass
class Tree:
    positions:object
    root:bytes
    material:object=None
    raw:bool=False
    semantic:bool=False
    ranks:tuple=()


@dataclass
class Part:
    start:int
    n:int
    ref:object
    coupon:bytes|None
    known:bool
    free:bool
    var:int
    kids:tuple=()
    actual:object=None


def _run(by_key,routes,goals,prebound,raw_cells,material,leaves,wire,owner_budget):
    proving=material is not None;dest=bytearray() if proving else None;reader=None if proving else BytesIO(wire)
    routes=sorted({_key(k) for k in routes});U=set(goals);settled=set(prebound)
    require(all(type(p) is int and 0<=p<1<<64 for p in U) and settled<=U and type(owner_budget) is int and owner_budget>0,
            'invalid raw goals or external raw authorization')
    if not proving:require(all(p in leaves and type(leaves[p]) is bytes and len(leaves[p])==32 for p in U),'missing candidate raw body digest')
    chosen=set(routes);mapping={k:[] for k in routes};flat={};others={};coupons={};U_order=sorted(U)
    requested_groups=0;requested_fallback=0
    def touches(P):
        a=bisect_left(U_order,P[0]);return a<len(U_order) and U_order[a]<=P[-1] and (isinstance(P,range) or any(p in U for p in P))
    def setup(k,e,r):
        nonlocal requested_fallback
        node=_material_node(material[k,e]) if proving else None
        if node is not None:require(node.ref==r,'original manifest and local native history disagree')
        if forced(r.first,r.last,r.count):P=determined(r.first,r.last,r.count)
        else:
            truth=tuple(_listed(node)) if proving else None
            P=_geometry(r.first,r.last,r.count,dest,reader,truth)
            if proving:require(tuple(P)==truth,'original incidence order differs from local group')
            requested_fallback+=1
        return Tree(P,r.root,node,semantic=not forced(r.first,r.last,r.count))
    for k in routes:
        prior=-1;prev_date=0
        for e,r in by_key.get(k,()):
            r.encode();require(e>prev_date and r.first>prior,'untrusted or overlapping original-group order');prior=r.last;prev_date=e
            if r not in flat:flat[r]=setup(k,e,r)
            mapping[k].extend(flat[r].positions);requested_groups+=1
    phase=len(dest) if proving else reader.tell()
    # Scope-wide original manifests also bind the same NP subtree when its ordered positions are forced.
    for k,groups in by_key.items():
        for e,r in groups:
            if not forced(r.first,r.last,r.count):continue
            ident=(r.first,r.last,r.count);known=coupons.setdefault(ident,r.root);require(known==r.root,'conflicting same-origin native occurrence roots')
            if k not in chosen and r not in flat and r not in others:
                P=determined(r.first,r.last,r.count)
                if touches(P):others[r]=(k,e)
    for r,(k,e) in others.items():flat[r]=setup(k,e,r)
    sources=list(flat.values());raw_count=0;last_end=0;raw_coupons={}
    for start,n,root in raw_cells:
        require(type(start) is int and type(n) is int and start>=last_end and n>0 and n&(n-1)==0 and start%n==0 and
                start+n<=1<<64 and type(root) is bytes and len(root)==32,'expected disjoint aligned original RFC cells')
        raw_coupons[start,n]=root;last_end=start+n
        P=range(start,start+n)
        if touches(P):sources.append(Tree(P,root,raw=True));raw_count+=1
    coupon_starts=sorted({k[0] for k in coupons}|{a for a,w in raw_coupons if w==1})
    model=Closure();nodes=[];owners={p:[] for p in U};raw_owners={}
    def activate(part,positive):
        model.fixed.append((part.var,positive))
    def build(tree,start,n,actual,at_root):
        P=tree.positions;first=P[start];last=P[start+n-1];sel=not tree.raw;ambiguous=sel and not forced(first,last,n)
        coupon=tree.root if at_root else (raw_coupons.get((first,n)) if tree.raw else coupons.get((first,last,n)) if forced(first,last,n) else None)
        if n==1 and not tree.raw and coupon is None and (first,1) in raw_coupons:
            coupon=np.atom(first,raw_coupons[first,1]).root
        low=bisect_left(tree.ranks,start);high=bisect_left(tree.ranks,start+n)
        have=high-low;known=have==n
        # An untouched raw subtree needs one digest. A native subtree may still be freely
        # reconstructed from another exact group/leaf already present in the licensed source.
        i=bisect_left(coupon_starts,first)
        can_have_native=sel and i<len(coupon_starts) and coupon_starts[i]<=last
        if n>1 and (have or tree.semantic and ambiguous or coupon is None and can_have_native):
            l=split_size(n);children=actual.children if actual is not None else (None,None)
            kids=(build(tree,start,l,children[0],False),build(tree,start+l,n-l,children[1],False))
        else:kids=()
        free=coupon is not None or (all(c.free for c in kids) if kids else n==1 and known)
        delta=sum(not c.free for c in kids)-int(not free) if kids else 0
        require(delta>=0,'inconsistent native proof closure')
        ix=model.node(delta if sel else -delta);part=Part(start,n,(first,last,n),coupon,known,free,ix,kids,actual)
        for c in kids:model.arcs.append((c.var,ix) if sel else (ix,c.var))
        if sel and tree.semantic and ambiguous:activate(part,True)
        if not kids:
            if have:
                require(n==1,'missing original rank path')
                if sel:owners[first].append(ix)
                else:raw_owners[first]=ix
            else:activate(part,not sel)
        return part
    for s in sources:
        P=s.positions;ranks=[]
        mass=P.stop-P.start if isinstance(P,range) else len(P)
        for i in range(bisect_left(U_order,P[0]),bisect_right(U_order,P[-1])):
            pos=U_order[i];j=pos-P.start if isinstance(P,range) else bisect_left(P,pos)
            if j<mass and P[j]==pos:ranks.append(j)
        s.ranks=tuple(ranks)
        node=build(s,0,mass,s.material,True);nodes.append(node)
        if node.known:
            def use(p):
                if not p.kids:
                    activate(p,not s.raw);settled.add(s.positions[p.start])
                else:
                    for c in p.kids:use(c)
            use(node)
    initial=list(model.fixed);constraints=[];choices=[]
    for p in sorted(U-settled):
        alts=owners[p];raw=raw_owners.get(p)
        require(alts or raw is not None,'a goal has no licensed CARRY or original raw owner')
        if len(alts)>1:choices.append((raw,tuple(alts)));continue
        if not alts:initial.append((raw,False))
        elif raw is None:initial.append((alts[0],True))
        else:constraints.append((raw,alts[0]))
    multiplicity=prod(len(v) for _,v in choices);exhaustive=multiplicity<=owner_budget
    candidates=product(*(v for _,v in choices)) if exhaustive else (tuple(v[0] for _,v in choices),)
    score=None;best=None
    for alt in candidates:
        model.fixed=initial.copy();extra=constraints.copy()
        for chosen_owner,(raw,_) in zip(alt,choices,strict=True):
            if raw is None:model.fixed.append((chosen_owner,True))
            else:extra.append((raw,chosen_owner))
        price,pick=model.solve(extra)
        if score is None or price<score:score=price;best=pick
    # The raw-family switch uses the opposite closure polarity. Sum the nonnegative actual activation deltas.
    tariff=score-sum(min(0,c) for c in model.costs);words=Words();bound=set(prebound)
    def value(s,p):
        f,l,n=p.ref;opened=best[p.var]!=s.raw
        if not opened and p.coupon is not None:return p.coupon
        if not opened and not p.free:
            if proving:
                if s.raw:h=material.raw_subroot(f,n)
                else:h=p.actual.ref.root
                dest.extend(h)
            else:h=take(reader,32)
            words.add(s.raw,n);return h
        if not p.kids:
            require(n==1 and f in U,'undisclosed raw leaf has no native witness')
            bound.add(f)
            if proving:return material.raw_subroot(f,1) if s.raw else p.actual.ref.root
            return leaves[f] if s.raw else np.atom(f,leaves[f]).root
        a,b=p.kids
        x=value(s,a);y=value(s,b)
        if s.raw:return TreeHash.join(x,y)
        return np.join(np.Ref(*a.ref,x),np.Ref(*b.ref,y)).root
    for tree,node in zip(sources,nodes,strict=True):
        result=value(tree,node);require(result==tree.root,'body or group geometry does not match authentic original commitment')
    require(bound==U,'a returned raw digest was not checked')
    if not proving:require(not reader.read(1),'extra CARRY payload proof bytes')
    require(words.total==tariff,'cut price and actual native proof differ')
    stats=dict(groups=requested_groups,geometry_groups=requested_fallback,auxiliary_groups=len(others),raw_cells=raw_count,
        metadata_bytes=phase,sibling_words=words.total,np_words=words.np,raw_words=words.raw,omitted_full_ref_bytes=24*words.np,
        compact_np_metadata_bytes_saved=words.compact,unique_goals=len(U),free_preresolved=len(settled),
        overlapping_owner_goals=len(choices),owner_choices=multiplicity,exact_ownership=exhaustive,closure_variables=len(model.costs),
        charged_bytes=phase+32*words.total)
    return (bytes(dest) if proving else {k:tuple(v) for k,v in mapping.items()}),stats


class Words:
    def __init__(self):self.total=self.np=self.raw=self.compact=0
    def add(self,raw,n):
        self.total+=1
        if raw:self.raw+=1
        else:self.np+=1;self.compact+=9 if n==1 else 25


def prove(by_key,routes,material,goals,*,prebound=(),raw_cells=(),owner_budget=128):
    """Return interleaved native geometry fields and opaque sibling SHA words; body bytes belong to the caller."""
    return _run(by_key,routes,goals,prebound,raw_cells,material,None,None,owner_budget)


def read(by_key,routes,goals,leaves,wire,*,prebound=(),raw_cells=(),owner_budget=128):
    """Return complete positions for every selected route; prebound means externally verified original body hashes."""
    return _run(by_key,routes,goals,prebound,raw_cells,None,leaves,wire,owner_budget)


def preview_positions(by_key,routes,wire):
    """Decode proposed geometry to derive a query union. Only read() authenticates sparse refinements."""
    r=BytesIO(wire);per={};out={}
    for k in sorted({_key(q) for q in routes}):
        out[k]=[]
        for e,ref in by_key.get(k,()):
            if ref not in per:
                per[ref]=_geometry(ref.first,ref.last,ref.count,None,r,None)
            out[k].extend(per[ref])
    return {k:tuple(v) for k,v in out.items()},r.tell()
