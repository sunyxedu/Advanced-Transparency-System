"""Check that an arbitrary live layout changes only licensed heads and the true splices of struck gaps."""

from hashlib import sha256
from heapq import heapify,heappop,heappush
from io import BytesIO

from ct_semantic_index import varint
from native_reorder_tape import natural,take
from packed_digit_runs import require
from traffic_linked_directory import EMPTY,edits,leaf


def _frontier(nodes,root,open_forks,points):
    cells=set();stack=[root] if root else []
    while stack:
        v=stack.pop()
        if v in points:continue
        if v not in open_forks:cells.add(v);continue
        tag,a,b=nodes[v];require(tag==1,'required path stops before an edited record');stack.extend((a,b))
    return cells


def _agree(nodes,weights,roots,opened,points):
    remaining=[_frontier(nodes,r,v,p) for r,v,p in zip(roots,opened,points,strict=True)]
    heap=[(-weights[v],side,v) for side,ids in enumerate(remaining) for v in ids];heapify(heap)
    while heap:
        _,side,v=heappop(heap)
        if v not in remaining[side]:continue
        remaining[side].remove(v)
        if v in remaining[1-side]:
            remaining[1-side].remove(v);continue
        tag,a,b=nodes[v];require(tag==1,'unlicensed changed, added or removed key outside the spliced gaps')
        opened[side].add(v)
        for child in (a,b):
            remaining[side].add(child);heappush(heap,(-weights[child],side,child))


def _key(k,ids):
    return b'\0'+varint(ids[k]) if k in ids else b'\1'+k.to_bytes(32,'big')


def make(nodes,hashes,mass,roots,routes,epoch,source_changes,linked_edits):
    src={k:(old,new) for k,old,new in source_changes};public=sorted(src);ids={k:i for i,k in enumerate(public)}
    updated=sorted(k for k,_,_ in linked_edits);new_ids={k:i for i,k in enumerate(updated)}
    opened=[set(),set()];points=[{},{}]
    for side,t in enumerate((epoch-1,epoch)):
        for k,old,new in linked_edits:
            value=(old,new)[side]
            if value is None:continue
            edges=set();require(routes.lookup(nodes,roots,t,k,edges)==value,'old or new route changed unexpectedly')
            opened[side].update(v for v,_ in edges)
            u=roots[t]
            while nodes[u][0]:
                _,a,b=nodes[u];u=b if (u,1) in edges else a
            require(nodes[u][1]==k,'incorrect source leaf path');points[side][u]=k
    _agree(nodes,mass,(roots[epoch-1],roots[epoch]),opened,points)
    old_refs={};wire=bytearray(b'TAdelta1')
    def write(side,root):
        todo=[root]
        while todo:
            v=todo.pop()
            if not v:wire.append(0);continue
            if v in points[side]:
                k=points[side][v];wire.append(2)
                if side:wire.extend(varint(new_ids[k]))
                else:
                    _,_,(nxt,h)=nodes[v];wire.extend(_key(k,ids)+_key(nxt,ids))
                    if k not in src:wire.extend(h)
                    else:require(src[k][0]==h,'source did not supply the old head')
            elif v in opened[side]:
                wire.append(3);_,a,b=nodes[v];todo.extend((b,a))
            else:
                wire.append(1)
                if side:
                    require(v in old_refs,'missing conserved old fragment');wire.extend(varint(old_refs[v]))
                else:old_refs[v]=len(old_refs);wire.extend(hashes[v])
    write(0,roots[epoch-1]);write(1,roots[epoch])
    return bytes(wire)


def verify(old_root,source_changes,wire):
    r=BytesIO(wire);require(take(r,8)==b'TAdelta1','wrong adjacency update')
    src={k:(old,new) for k,old,new in source_changes};keys=sorted(src)
    require(len(keys)==len(source_changes),'duplicate source input')
    old_rows={};shared=[];used=set();new_rows={};new_keys=[];seen=set();unique=set()
    work=dict(old_forks=0,new_forks=0,old_leaves=0,new_leaves=0,shared=0)
    def field():
        tag=take(r,1)[0]
        if tag==1:return int.from_bytes(take(r,32),'big')
        j=natural(r);require(tag==0 and j<len(keys),'unknown source key reference');return keys[j]
    def terminal(side,tag,is_root):
        if tag==0:
            require(is_root,'empty child inside native accumulator');return EMPTY
        if tag==1:
            if side:
                j=natural(r);require(j<len(shared) and j not in used,'duplicated or invented original subtree')
                used.add(j);return shared[j]
            h=take(r,32);require(h!=EMPTY and h not in unique,'repeated live fragment')
            unique.add(h);shared.append(h);return h
        if tag==2:
            if side:
                j=natural(r);require(j<len(new_keys) and j not in seen,'duplicated or excess new point')
                seen.add(j);k=new_keys[j];nxt,h=new_rows[k];work['new_leaves']+=1
            else:
                k=field();nxt=field()
                h=take(r,32) if k not in src else src[k][0]
                require(k not in old_rows and h is not None,'new or duplicate point in old state')
                old_rows[k]=nxt,h;work['old_leaves']+=1
            return leaf(k,nxt,h)
        raise ValueError('unknown native transition instruction')
    def parse(side):
        parents=[]
        while True:
            tag=take(r,1)[0]
            if tag==3:
                parents.append(None);work['new_forks' if side else 'old_forks']+=1;continue
            h=terminal(side,tag,not parents)
            while parents and parents[-1] is not None:h=sha256(b'\1'+parents.pop()+h).digest()
            if not parents:return h
            parents[-1]=h
    require(parse(False)==old_root,'incorrect originating native directory')
    new_rows=edits(source_changes,old_rows,old_root==EMPTY);new_keys=sorted(new_rows)
    result=parse(True)
    require(len(used)==len(shared) and len(seen)==len(new_keys) and not r.read(1),'dropped original subtree or source edit')
    work['shared']=len(shared);work['bytes']=len(wire)
    return result,work
