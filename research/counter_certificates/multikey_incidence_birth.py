"""Condition an old name-registry absence frontier on its genuine fixed birth-leaf contract."""

from ct_semantic_index import key_bytes,varint
from incidence_directory import BORN_VALUE
from monotone_graph import Reader
from compact_manifest_projection import natural
from ordered_catalog_splice import Head,Node,parent
from packed_digit_runs import require


TAG=b"IBcut2"


def pack(root,stops,*,full=False):
    todo=[root];program=[];names=set()
    while todo:
        v=todo.pop();h=v.head
        if v.left is not None and (full or v not in stops):
            program.append(None);todo.extend((v.right,v.left))
        else:
            require(h.lo[1]==h.hi[1]==0 and (h.n!=1 or h.body==BORN_VALUE),"wrong original registry leaf")
            program.append(h);names.update((h.lo[0],h.hi[0]))
    ordered=sorted(names);ids={k:i for i,k in enumerate(ordered)}
    out=bytearray(TAG+varint(len(ordered)))
    previous=b""
    for k in ordered:
        common=0
        while common<min(len(k),len(previous)) and k[common]==previous[common]:common+=1
        out.extend(varint(common)+varint(len(k)-common)+k[common:]);previous=k
    for h in program:
        if h is None:out.append(0)
        elif h.n==1:out.extend(b"\1"+varint(ids[h.lo[0]]))
        else:
            out.extend(b"\2"+varint(h.n)+varint(h.height-(h.n-1).bit_length())+
                       varint(ids[h.lo[0]])+varint(ids[h.hi[0]]-ids[h.lo[0]])+h.body)
    return bytes(out)


def read(pin,count,missing,blob):
    r=Reader(blob);require(r.take(len(TAG))==TAG,"wrong compact native registry cut")
    d=natural(r);names=[];previous=b""
    for _ in range(d):
        n=natural(r);size=natural(r)
        require(n<=len(previous),"invalid name prefix reuse")
        k=previous[:n]+r.take(size)
        require(key_bytes(k) and previous<k,"noncanonical original names")
        names.append(k);previous=k
    stack=[];tasks=[False];fringe=0;index=0
    while tasks:
        if tasks.pop():
            b=stack.pop();stack[-1]=parent(stack[-1],b)
            continue
        op=r.number(1)
        if op==0:
            tasks.extend((True,False,False))
            continue
        if op==1:
            ix=natural(r);require(ix<d,"unavailable birth name")
            lo=hi=names[ix];h=Head(1,0,(lo,0),(hi,0),BORN_VALUE)
        else:
            require(op==2,"bad compact registry opcode")
            n=natural(r);extra=natural(r);a=natural(r);b=a+natural(r)
            require(1<n and a<b<d,"invalid old name interval")
            lo,hi=names[a],names[b]
            h=Head(n,(n-1).bit_length()+extra,(lo,0),(hi,0),r.take(32))
        while index<len(missing) and missing[index]<lo:index+=1
        require(index==len(missing) or missing[index]>hi,"name might appear inside old native slice")
        stack.append(Node(h));fringe+=1
    r.done()
    require(len(stack)==1 and (stack[0].head.n,stack[0].head.digest)==(count,pin),"different original name registry")
    return fringe
