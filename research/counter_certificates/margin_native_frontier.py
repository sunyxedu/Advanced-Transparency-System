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
    hint:bytes=b''


def encode_hint(n,lo,hi,J,mode):
    if mode is None:return b''
    selected=set(J);default=set(range(lo,hi));width=max(1,(n.bit_length()+7)//8)
    if mode=='default':
        require(selected==default,'unexpected default cut');return b''
    if mode=='bits':
        bits=bytearray((n+7)//8)
        for i in selected:bits[i//8]|=1<<(i%8)
        return b'B'+bits
    if mode in ('include','exclude'):
        ids=sorted(selected-default if mode=='include' else set(range(n))-selected)
        return (b'I' if mode=='include' else b'E')+b''.join(i.to_bytes(width,'big') for i in ids)
    require(mode=='runs','unknown cut hint')
    bounds=[i for i in range(n+1) if (i in selected)!=((i-1) in selected)]
    return b'R'+b''.join(i.to_bytes(width,'big') for i in bounds)


def decode_hint(n,lo,hi,hint):
    if not hint:return tuple(range(lo,hi))
    width=max(1,(n.bit_length()+7)//8);tag,data=hint[:1],hint[1:]
    if tag==b'B':
        require(len(data)==(n+7)//8 and (not n%8 or data[-1]<(1<<(n%8))),'bad native cut bitmap')
        return tuple(i for i in range(n) if data[i//8]>>(i%8)&1)
    require(len(data)%width==0,'truncated cut coordinate')
    ids=[int.from_bytes(data[i:i+width],'big') for i in range(0,len(data),width)]
    require(ids==sorted(set(ids)) and all(i<=n for i in ids),'unordered cut coordinates')
    if tag==b'R':
        require(len(ids)%2==0,'unfinished cut run')
        return tuple(i for a,b in zip(ids[::2],ids[1::2],strict=True) for i in range(a,b))
    require(tag in (b'I',b'E') and all(i<n and not lo<=i<hi for i in ids),'incorrect explicit cut')
    out=set(range(lo,hi))|set(ids) if tag==b'I' else set(range(n))-set(ids)
    return tuple(sorted(out))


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


def optimal(scope,trees,key,lo,hi,*,base=0,hint_mode=None,row_bytes=0):
    require(scope.extrema and 0<=lo<=hi<=scope.n,'invalid original empty-window scope')
    roots={k:pt.root.ref for k,pt in trees.items()}
    expected={k:(v.first-base,v.last-base,v.count) for k,v in roots.items()}
    require(expected==scope.meta,'unbound original native group set')
    target=trees.get(key)
    if not target or not eligible(target.root.ref,lo+base,hi+base):
        verify(scope.fanout,roots,key,lo,hi,(),{},base=base)
        return Opening(tuple(range(lo,hi)) if hint_mode is not None else (),{},0,0)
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
    direct_cost=len(direct)+row_bytes
    best=Opening(tuple(range(lo,hi)) if hint_mode is not None else (),{key:direct},direct_cost,direct_cost)
    verify(scope.fanout,roots,key,lo,hi,best.columns,best.packets,base=base)
    for cut_index,stop in enumerate(path):
        compulsory=set(path[:cut_index]);fixed_cost=sum(target.price[i] for i in compulsory)+row_bytes*bool(compulsory)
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
                pay(enter,leave,tree.price[i]+(row_bytes if i==0 else 0));spec[k,i]=(enter,leave)
        pos=positions[key];a,b=bisect_right(pos,stop_ref.first),bisect_left(pos,stop_ref.last)
        model.fixed.extend((columns[p-base],False) for p in pos[a:b])
        model.fixed.extend((columns[p],True) for p in range(max(lo,stop_ref.first+1-base),min(hi,stop_ref.last-base)))
        width=max(1,(scope.n.bit_length()+7)//8);constant=0
        if hint_mode is not None:
            model.fixed.extend((columns[p],True) for p in range(lo,hi))
            if hint_mode=='default':model.fixed.extend((v,False) for j,v in enumerate(columns) if not lo<=j<hi)
            elif hint_mode=='bits':constant=1+(scope.n+7)//8
            elif hint_mode in ('include','exclude'):
                constant=1
                for j,v in enumerate(columns):
                    if lo<=j<hi:continue
                    if hint_mode=='include':model.costs[v]+=width
                    else:constant+=width;model.costs[v]-=width
            elif hint_mode=='runs':
                constant=1;model.costs[columns[0]]+=width;model.costs[columns[-1]]+=width
                for v,w in zip(columns,columns[1:]):pay(v,w,width);pay(w,v,width)
            else:raise ValueError('unknown cut hint tariff')
        score,side=model.solve(())
        if fixed_cost+score+constant>=best.cost:continue
        J=tuple(p for p,v in enumerate(columns) if side[v]);opened={k:set() for k in trees};opened[key].update(compulsory)
        for (k,i),(enter,leave) in spec.items():
            if side[enter] and not side[leave]:opened[k].add(i)
        packets={k:encode(trees[k],s) for k,s in opened.items() if s}
        hint=encode_hint(scope.n,lo,hi,J,hint_mode)
        cost=sum(map(len,packets.values()))+row_bytes*len(packets)+len(hint)
        require(cost==fixed_cost+score+constant,'wrong native hyperedge price')
        verify(scope.fanout,roots,key,lo,hi,J,packets,base=base)
        best=Opening(J,packets,cost,direct_cost,hint)
    return best


def wire_optimum(scope,trees,key,lo,hi,*,base=0):
    width=max(1,((len(trees)-1).bit_length()+7)//8)
    return min((optimal(scope,trees,key,lo,hi,base=base,hint_mode=mode,row_bytes=width)
                for mode in ('default','bits','include','exclude','runs')),key=lambda plan:plan.cost)
