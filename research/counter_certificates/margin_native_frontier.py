"""Optimal authentic native group refinements (including sibling counts) for one original empty interval."""

from bisect import bisect_left,bisect_right
from dataclasses import dataclass
from checkpoint_buffer import compact_ref
from margin_components import RangeGraph
from margin_inference import Margins
from margin_native_cut import ProofTree
from margin_tie_opening import read
from packed_digit_runs import require
from rank_integer_flow import SparseClosure


def eligible(ref,lo,hi):
    return ref.count>2 and ref.count<ref.last-ref.first+1 and max(lo,ref.first+1)<min(hi,ref.last)


def encode(tree,opened):
    if not opened:return b''
    pick={id(tree.nodes[i]) for i in opened};out=bytearray()
    def emit(n):
        if id(n) not in pick:out.extend(compact_ref(n.ref));return
        out.append(2);l,r=n.children;emit(l);emit(r)
    emit(tree.root)
    require(len(out)==sum(tree.price[i] for i in opened),'missing ancestor in native opening forest')
    return bytes(out)


@dataclass(frozen=True)
class Opening:
    columns:tuple
    packets:dict
    cost:int
    direct:int


def verify(fanout,groups,key,lo,hi,columns,packets,*,base=0):
    require(0<=lo<=hi<=len(fanout) and set(packets)<=set(groups),'wrong native row or time region')
    refined={};targets=[]
    for k,root in groups.items():
        refs=read(root,{},packets[k]) if k in packets else (root,)
        for j,v in enumerate(refs):
            f,l=v.first-base,v.last-base
            refined[k,j]=f,l,v.count
            if k==key and max(f,lo)<min(l+1,hi):targets.append((k,j))
    checked=Margins(fanout,refined)
    for target in targets:checked.check_zero(target,range(lo,hi),columns)


def optimal(scope,trees,key,lo,hi,*,base=0):
    require(scope.extrema and 0<=lo<=hi<=scope.n,'invalid original empty-window scope')
    roots={k:pt.root.ref for k,pt in trees.items()}
    expected={k:(v.first-base,v.last-base,v.count) for k,v in roots.items()}
    require(expected==scope.meta,'unbound original native group set')
    target=trees.get(key)
    if not target or not eligible(target.root.ref,lo+base,hi+base):
        verify(scope.fanout,roots,key,lo,hi,(),{},base=base)
        return Opening((),{},0,0)
    positions={k:sorted(tree.where) for k,tree in trees.items()}
    require(bisect_left(positions[key],lo+base)==bisect_left(positions[key],hi+base),'claimed empty window has a genuine hit')
    at={id(n):i for i,n in enumerate(target.nodes)}
    v=target.root;path=[]
    while eligible(v.ref,lo+base,hi+base):
        path.append(at[id(v)])
        children=[ch for ch in v.children if eligible(ch.ref,lo+base,hi+base)]
        require(len(children)<=1,'not an original empty gap')
        if not children:break
        v=children[0]
    direct=encode(target,set(path))
    best=Opening((),{key:direct},len(direct),len(direct))
    verify(scope.fanout,roots,key,lo,hi,best.columns,best.packets,base=base)
    for cut_index,stop in enumerate(path):
        compulsory=set(path[:cut_index]);fixed_cost=sum(target.price[i] for i in compulsory)
        if fixed_cost>=best.cost:continue
        model=SparseClosure()
        def node():return model.node(0)
        def imply(a,b):model.arcs.append((a,b))
        def pay(a,b,w):
            z=model.node(w);imply(a,z);imply(b,z);model.costs[b]-=w
        columns=[node() for _ in range(scope.n)]
        raw_tree=RangeGraph(scope.n,node,imply,columns)
        stop_ref=target.nodes[stop].ref;spec={}
        for k,tree in trees.items():
            if not tree.nodes:continue
            ps=positions[k];rank={p:j for j,p in enumerate(ps)}
            pos_tree=RangeGraph(len(ps),node,lambda a,b:imply(b,a),[columns[p-base] for p in ps])
            cells=[]
            for x,y in zip(ps,ps[1:]):
                g=node();cells.append(g)
                if x+1<y:raw_tree.attach(g,x+1-base,y-base)
            gap_tree=RangeGraph(len(cells),node,imply,cells)
            for i,v in enumerate(tree.nodes):
                r=v.ref
                if k==key and (i in compulsory or stop_ref.first<=r.first<=r.last<=stop_ref.last):
                    continue
                p=rank[r.first];q=rank[r.last];enter=node();leave=node()
                pos_tree.attach(enter,p+1,q)
                gap_tree.attach(leave,p,q)
                pay(enter,leave,tree.price[i]);spec[k,i]=(enter,leave)
        pos=positions[key];a,b=bisect_right(pos,stop_ref.first),bisect_left(pos,stop_ref.last)
        model.fixed.extend((columns[p-base],False) for p in pos[a:b])
        model.fixed.extend((columns[p],True) for p in range(max(lo,stop_ref.first+1-base),min(hi,stop_ref.last-base)))
        score,side=model.solve(())
        if fixed_cost+score>=best.cost:continue
        J=tuple(p for p,v in enumerate(columns) if side[v]);opened={k:set() for k in trees};opened[key].update(compulsory)
        for (k,i),(enter,leave) in spec.items():
            if side[enter] and not side[leave]:opened[k].add(i)
        packets={k:encode(trees[k],s) for k,s in opened.items() if s}
        cost=sum(map(len,packets.values()));require(cost==fixed_cost+score,'wrong native hyperedge price')
        verify(scope.fanout,roots,key,lo,hi,J,packets,base=base)
        best=Opening(J,packets,cost,len(direct))
    return best
