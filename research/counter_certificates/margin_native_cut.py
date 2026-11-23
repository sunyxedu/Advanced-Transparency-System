"""Minimum native positive disclosures making one key's requested omissions inevitable under fixed margins."""

from dataclasses import dataclass
from io import BytesIO
from struct import unpack

from checkpoint_buffer import compact_ref
from margin_components import RangeGraph,check_assignment,zero_runs
import nested_postings as native
from packed_digit_runs import require
from rank_integer_flow import SparseClosure
from rank_page_cover import split_size


def positive_ranges(ref):
    if ref.count==ref.last-ref.first+1:return ((ref.first,ref.last+1),)
    return ((ref.first,ref.first+1),(ref.last,ref.last+1))


class ProofTree:
    def __init__(self,root):
        self.root=root;self.where={};self.nodes=[];self.parents=[];self.price=[]
        def walk(node,parent):
            r=node.ref
            for a,b in positive_ranges(r):
                for p in range(a,b):self.where.setdefault(p,parent)
            if r.count<=2 or r.count==r.last-r.first+1:return
            j=len(self.nodes);left,right=node.children
            self.nodes.append(node);self.parents.append(parent)
            self.price.append(1+len(compact_ref(left.ref))+len(compact_ref(right.ref))-
                              (len(compact_ref(r)) if j else 0))
            walk(left,j);walk(right,j)
        walk(root,None)

    def pack(self,points):
        take=set()
        for p in points:
            j=self.where[p]
            while j is not None and j not in take:
                take.add(j);j=self.parents[j]
        if not take:return b''
        opened={id(self.nodes[i]) for i in take}
        out=bytearray()
        def store(node):
            if id(node) not in opened:out.extend(compact_ref(node.ref));return
            out.append(2);left,right=node.children;store(left);store(right)
        store(self.root)
        require(len(out)==sum(self.price[i] for i in take),'unexpected native proof tariff')
        return bytes(out)


def read_proof(expected,packet):
    """All extrema/dense membership inferred even from opaque sibling headers are returned."""
    front=[]
    if packet:
        r=BytesIO(packet)
        def take(n):
            v=r.read(n);require(len(v)==n,'truncated native margin proof');return v
        def read_tree(depth):
            require(depth<=65,'impossible native posting depth')
            tag=take(1)[0]
            if tag==2:
                l=read_tree(depth+1);right=read_tree(depth+1)
                parent=native.join(l,right)
                require(l.count==split_size(parent.count),'wrong original group topology')
                return parent
            require(tag in (0,1),'unknown original group token')
            if tag==0:
                p=int.from_bytes(take(8),'big');ref=native.Ref(p,p,1,take(32))
            else:
                ref=native.Ref(*unpack('>QQQ32s',take(56)))
                require(ref.count>1,'noncanonical group header')
            ref.encode();front.append(ref)
            return ref
        require(read_tree(0)==expected and not r.read(1),'incorrect native margin root or trailing bytes')
    else:front=[expected]
    return {p for ref in front for a,b in positive_ranges(ref) for p in range(a,b)}


@dataclass
class Cut:
    cost:int
    columns:tuple
    packets:dict
    cells:dict
    graph_nodes:int
    graph_arcs:int


def minimum(scope,actual,key,targets,*,proof_trees=None,unit_price=1):
    """Exact priced cut with native positive frontiers or per-positive prices. No direct negative licenses."""
    check_assignment(scope,actual)
    require(proof_trees is None or scope.extrema,"original reference extrema must already be licensed")
    goals=set(targets);actual_target=set(actual.get(key,()))
    require(not goals&actual_target and not any(scope.known_one(key,p) for p in goals),'claimed negative actually present')
    a,b,_=scope.unknown.get(key,(0,0,0));goals={p for p in goals if a<=p<b}
    if not goals:return Cut(0,(),{},{},0,0)
    model=SparseClosure()
    def node():return model.node(0)
    def imp(u,v):model.arcs.append((u,v))
    def charge(u,v,c):
        # A directed finite cut c[chosen(u) and not chosen(v)] written as a closure cost.
        require(type(c) is int and c>=0,'invalid disclosure tariff')
        if c:
            z=model.node(c);imp(u,z);imp(v,z);model.costs[v]-=c
    rows={k:node() for k in actual};cols=[node() for _ in range(scope.n)]
    tree=RangeGraph(scope.n,node,imp,cols)
    for k,(a,b,_) in scope.unknown.items():
        pp=actual[k]
        zero_runs(a,b,pp,lambda l,h:tree.attach(rows[k],l,h))
        if proof_trees is None:
            for p in pp:
                c=unit_price(k,p) if callable(unit_price) else unit_price
                charge(cols[p],rows[k],c)
        else:
            proof=proof_trees[k];native_nodes=[node() for _ in proof.nodes]
            for j,q in enumerate(native_nodes):
                parent=proof.parents[j]
                if parent is not None:imp(q,native_nodes[parent])
                charge(q,rows[k],proof.price[j])
            for p in pp:
                j=proof.where[p]
                if j is not None:imp(cols[p],native_nodes[j])
    model.fixed=[(cols[p],True) for p in goals]+[(rows[key],False)]
    optimum,side=model.solve(())
    J={p for p in range(scope.n) if side[cols[p]]}
    cells={k:tuple(p for p in pp if p in J) for k,pp in actual.items() if not side[rows[k]]}
    cells={k:pp for k,pp in cells.items() if pp}
    opened={};facts=set()
    if proof_trees is None:
        cost=0
        for k,ps in cells.items():
            for p in ps:
                cost+=unit_price(k,p) if callable(unit_price) else unit_price;facts.add((k,p))
    else:
        for k,ps in cells.items():
            pt=proof_trees[k];packet=pt.pack(ps)
            if packet:opened[k]=packet
            a,b,_=scope.unknown[k]
            facts.update((k,p) for p in read_proof(pt.root.ref,packet) if a<=p<b)
        cost=sum(map(len,opened.values()))
    require(cost==optimum,'positive license cost differs from native cut')
    scope.check_zero(key,goals,J,facts)
    return Cut(cost,tuple(sorted(J)),opened,cells,len(model.costs),len(model.arcs))
