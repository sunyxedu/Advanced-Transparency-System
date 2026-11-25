"""Joint publication-root controls for frequency banks and the neighbor-authenticated posting AVL."""

from collections import defaultdict
from types import SimpleNamespace

import grouped_incidence_neighbor_query as avl
from grouped_incidence_query import posting_proof,posting_check
from incidence_directory import Bank,Pin,Row,STACK_EMPTY,highest,key_id,level,stack_hash,top_range
from incidence_merkle import array_patch,nth,opaque
from laminar_rank_log import hashes
from ordered_catalog_receipt import _disjoint,_encode,verify_query
from packed_digit_runs import require
from vindex_cold_public import encode_increasing


def strip(proof):
    a,_,guards,sides=proof
    return [a,guards,sides]


def recover_post(count,through,q,material,ans):
    a,guards,sides=material
    k,lo,hi,last=q
    positions=[p for p,b in ans];records=[b for p,b in ans]
    post,ps=posting_check(count,through,lo,hi,last,[a,encode_increasing(positions),guards,sides],records)
    require(ps==positions,'incorrect raw occurrence ordinals')
    return post


def avl_prove(tree,positions,qs):
    require(tree is not None,'nonempty AVL head required')
    known=set();found={}
    for i,(key,lo,hi,last) in enumerate(qs):
        v=tree;neighbor=None
        while v.h>1:
            known.add(v)
            if key<v.name:neighbor=v.right;v=v.left
            else:v=v.right
        known.add(v)
        if v.name==key:
            p,_=posting_proof(v,positions[key],lo,hi,last)
            found[v.name]=(i,strip(p))
        elif key>v.name and neighbor is not None:
            while neighbor.h>1:known.add(neighbor);neighbor=neighbor.left
            known.add(neighbor)
    def cut(v):
        if v not in known:return [v.h,v.cached]
        if v.h>1:return [1,cut(v.left),cut(v.right)]
        if v.name in found:
            i,post=found[v.name]
            return [2,i,v.n,post]
        return [0,v.name,v.n,v.post.digest]
    return cut(tree)


def avl_read(pin,qs,material,answers):
    marks=[];visited=set()
    def restore(item):
        if len(item)==2:
            h,d=item;require(type(h) is int and 0<h<128 and type(d) is bytes and len(d)==32,'bad native AVL side')
            marks.append(None);return h,d
        if item[0]==1:
            require(len(item)==3,'bad AVL binary join');return avl.pair(restore(item[1]),restore(item[2]))
        if item[0]==2:
            _,i,n,proof=item;require(type(i) is int and 0<=i<len(qs) and i not in visited,'invalid matched AVL row')
            visited.add(i);key=qs[i][0];p=recover_post(n,pin.through,qs[i],proof,answers[i])
            return avl.restore([0,key,n,p],marks)
        require(len(item)==4 and item[0]==0,'unknown native AVL row')
        return avl.restore(item,marks)
    require(restore(material)==(pin.height,pin.root),'different authenticated AVL cut')
    for i,(key,_,_,_) in enumerate(qs):
        if i not in visited:
            before=marks[0] is not None and key<marks[0]
            after=marks[-1] is not None and key>marks[-1]
            between=any(a is not None and b is not None and a<key<b for a,b in zip(marks,marks[1:]))
            require(not answers[i] and (before or after or between),'missing exact AVL predecessor gap')


def fq_prove(owner,snap,qs):
    groups=defaultdict(list);absent=[]
    for i,(key,lo,hi,last) in enumerate(qs):
        located=owner.old_slot(key_id(key),snap.epoch)
        if located is None:absent.append(i)
        else:
            j,slot=located;groups[j].append((i,slot))
    birth=b''
    if absent:
        stops=set();todo=[snap.birth_tree] if snap.birth_tree else []
        while todo:
            v=todo.pop()
            if v.left is None or all(_disjoint(v.head,qs[i][0],0,1) for i in absent):stops.add(v)
            else:todo.extend((v.left,v.right))
        birth=_encode([snap.birth_tree] if snap.birth_tree else [],stops)
    if not groups:return [absent,birth,None]
    lo=min(groups);top=highest(snap.pin.incidence,'frequency');below,banks=top_range(snap.top,top,lo)
    material=[]
    for j,bank in enumerate(banks,lo):
        if j not in groups:
            material.append(bank.fields());continue
        old={};rows=[]
        for i,slot in groups[j]:
            key,left,hi,last=qs[i];node=nth(bank.root,bank.count,slot);v=node.value
            p,_=posting_proof(SimpleNamespace(n=v.count,post=v.post),owner.positions[key_id(key)],left,hi,last)
            rows.append([i,slot,v.touches,v.count,strip(p)]);old[slot]=node
        _,_,sides,_=array_patch(bank.count,bank.count,old,old,root=bank.root)
        material.append([bank.count,rows,b''.join(sides)])
    return [absent,birth,[lo,below.digest if below else STACK_EMPTY,material]]


def fq_read(pin,qs,proof,answers):
    absent,birth,stack=proof;present=set()
    require(len(set(absent))==len(absent),'repeated missing event')
    for i in absent:
        require(type(i) is int and 0<=i<len(qs) and not answers[i] and
                not verify_query([pin.births] if pin.keys else [],qs[i][0],0,1,birth),'unproven real name gap')
    if not absent:require(birth==b'','unneeded common birth tree')
    if stack is not None:
        lo,h,banks=stack
        require(type(lo) is int and 0<=lo<=highest(pin.incidence,'frequency') and (lo or h==STACK_EMPTY) and
                len(banks)==highest(pin.incidence,'frequency')-lo+1,'wrong bank tier range')
        for j,b in enumerate(banks,lo):
            if len(b)!=3:
                bank=Bank.open(b)
            else:
                n,rows,sides=b;old={}
                for i,slot,g,count,proof in rows:
                    require(type(i) is int and 0<=i<len(qs) and i not in present and i not in absent and
                            level(g,'frequency')==j and slot not in old,'invalid grouped frequency address')
                    present.add(i);post=recover_post(count,pin.through,qs[i],proof,answers[i])
                    old[slot]=Row(key_id(qs[i][0]),g,count,opaque(post)).node()
                root,_,_,_=array_patch(n,n,old,old,proof=hashes(sides));bank=Bank(n,root)
            h=stack_hash(j,bank,h)
        require(h==pin.banks,'wrong genuine frequency pin')
    require(present|set(absent)==set(range(len(qs))),'missing frequency answer')
