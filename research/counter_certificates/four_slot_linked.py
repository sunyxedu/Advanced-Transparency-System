"""Decode a physical 2–4 child adjacency directory and authenticate a membership or cyclic absence proof."""

from io import BytesIO
from hashlib import sha256

from ct_semantic_index import varint
from native_reorder_tape import natural,take
from packed_digit_runs import require
from traffic_linked_directory import EMPTY,gap,leaf


def branch(form,children):
    require(0<=form<=3 and len(children)==2+form.bit_count(),'inconsistent physical child count')
    prefix=b'\1' if form==0 else b'QFjoint1'+bytes([form])
    return sha256(prefix+b''.join(children)).digest()


def reload(data,keys):
    r=BytesIO(data);require(take(r,8)==b'QFjointD','incorrect linked file tag')
    get=lambda n:int.from_bytes(take(r,n),'big')
    nl,n2,n3,n4,nr,nv=(get(8) for _ in range(6));w,kw,vw,pooled=(get(1) for _ in range(4));total=nl+n2+n3+n4
    require(0<w<=8 and 0<kw<=8 and 0<vw<=8 and pooled in (0,1) and (pooled or nv==0) and
            nv<=nl and total<=len(data)//32 and nr<=len(data)//w,'invalid physical linked extent')
    def key():
        i=get(kw);require(i<len(keys),'invalid shared route index');return keys[i]
    values=[(key(),take(r,32)) for _ in range(nv)];nodes=[None];hashes=[EMPTY]
    for _ in range(nl):
        if pooled:
            j=get(vw);require(j<nv,'unbound shared head digest');k,h=values[j]
        else:k,h=key(),take(r,32)
        nxt=key();digest=take(r,32);require(leaf(k,nxt,h)==digest,'false original linked posting head')
        nodes.append((-1,(k,nxt,h)));hashes.append(digest)
    for arity,number in ((2,n2),(3,n3),(4,n4)):
        for _ in range(number):
            form=get(1) if arity==3 else (0 if arity==2 else 3)
            require(form in (0,1,2,3) and 2+form.bit_count()==arity,'invalid compressed tile')
            ids=tuple(get(w) for _ in range(arity));require(all(0<i<=total for i in ids),'unbound physical child')
            nodes.append((form,ids));hashes.append(take(r,32))
    for i in range(nl+1,len(nodes)):
        form,ids=nodes[i];require(branch(form,[hashes[j] for j in ids])==hashes[i],'different physical child digest')
    roots=[get(w) for _ in range(nr)];require(all(v<=total for v in roots) and not r.read(1),'invalid issued roots')
    return nodes,hashes,roots


def encode(q,proof):
    out=bytearray(b'QFjointQ')
    if proof is None:return bytes(out+b'\0')
    k,nxt,h,path=proof
    out.extend(b'\1' if q==k else b'\2'+k.to_bytes(32,'big'));out.extend(nxt.to_bytes(32,'big')+h+varint(len(path)))
    for form,i,other in reversed(path):out.extend(bytes([(form<<2)|i])+b''.join(other))
    return bytes(out)


def read(root,q,wire):
    r=BytesIO(wire);require(take(r,8)==b'QFjointQ','bad traffic answer tag');tag=take(r,1)[0]
    if tag==0:
        require(root==EMPTY and not r.read(1),'false empty linked root');return None
    require(tag in (1,2),'incorrect linked terminal')
    k=q if tag==1 else int.from_bytes(take(r,32),'big');nxt=int.from_bytes(take(r,32),'big');h=take(r,32)
    require(tag==1 or gap(k,nxt,q),'incorrect original cyclic nonmembership')
    z=leaf(k,nxt,h);depth=natural(r);require(depth<=len(wire)//32,'excessive linked point proof')
    for _ in range(depth):
        code=take(r,1)[0];form,i=divmod(code,4);m=2+form.bit_count()
        require(form<4 and i<m,'invalid local child selection');z=branch(form,[z if j==i else take(r,32) for j in range(m)])
    require(not r.read(1) and z==root,'incorrect linked historical proof');return h if tag==1 else None
