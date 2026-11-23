"""Literal and complete canonical posting subtrees for a known original record horizon."""

from compact_manifest_projection import Subsets
from monotone_graph import Reader
import nested_postings as hist
import ordered_positions as ef
from packed_digit_runs import require
from rank_page_cover import split_size


def size(n):
    return max(1,(n.bit_length()+7)//8)


def layout(ref):
    if ref.count==1:
        return 0
    if ref.count==ref.last-ref.first+1:
        return 4
    return 5 if ref.count==2 else 6


def fields(r,w):
    out=r.first.to_bytes(w,"big")
    if r.count>1:
        out+=r.last.to_bytes(w,"big")
        if layout(r)==6:
            out+=r.count.to_bytes(w,"big")
    return out


def opaque(r,w):
    return bytes([{0:0,4:7,5:8,6:1}[layout(r)]])+fields(r,w)+r.root


def numbers(reader,w,tag):
    a=reader.number(w)
    if tag==0:
        return a,a,1
    b=reader.number(w)
    require(a<b,"invalid original subtree endpoints")
    c=b-a+1 if tag in (4,7) else 2 if tag in (5,8) else reader.number(w)
    require(2<=c<=b-a+1,"invalid occurrence cardinality")
    return a,b,c


def subset(a,b,c):
    table=Subsets(b-a-1,c-2)
    _,low,upper=ef.geometry(a+1,b,c-2)
    length=low+(upper+7)//8
    if table.width is not None and table.width<=length:
        return table,table.width
    return None,length


def bulk_size(r,w,top):
    tag=layout(r)
    assert tag in (4,5,6)
    return 1+(0 if top else len(fields(r,w)))+(subset(r.first,r.last,r.count)[1] if tag==6 else 0)


def bulk_wire(node,w,top):
    r=node.ref
    tag=layout(r)
    out=bytearray([tag])
    if not top:
        out.extend(fields(r,w))
    if tag==6:
        positions=[]
        stack=[node]
        while stack:
            x=stack.pop()
            if x.children:
                stack.extend(reversed(x.children))
            else:
                positions.append(x.ref.first)
        table,_=subset(r.first,r.last,r.count)
        if table is None:
            out.extend(ef.encode(r.first+1,r.last,positions[1:-1]))
        else:
            out.extend(table.encode([p-r.first-1 for p in positions[1:-1]]))
    return bytes(out)


def full_positions(reader,tag,w,expected,n,*,payload_limit=None):
    a,b,c=(expected.first,expected.last,expected.count) if expected else numbers(reader,w,tag)
    available=len(reader.data)//4 if payload_limit is None else payload_limit
    require(a<b<n and 2<=c<=b-a+1 and c<=available,
            "impossible number of original payloads in bulk posting")
    require(tag==(4 if c==b-a+1 else 5 if c==2 else 6),"noncanonical bulk posting class")
    if tag==4:
        return range(a,b+1)
    if tag==5:
        return (a,b)
    table,length=subset(a,b,c)
    encoded=reader.take(length)
    if table is None:
        middle=ef.decode(a+1,b,c-2,encoded)
    else:
        middle=[a+1+i for i in table.read(Reader(encoded))]
    return (a,*middle,b)


def reductions(root,eligible,w,known):
    """Postorder list of eligible complete subtrees and their incremental wire rebates."""
    stack=[(root,False)]
    summaries={}
    out=[]
    while stack:
        node,combine=stack.pop()
        if not eligible(node):
            continue
        top=known and node is root
        if node.children is None:
            summaries[id(node)]=(True,1+(0 if top else w))
            continue
        a,b=node.children
        if not combine:
            stack.extend(((node,True),(b,False),(a,False)))
            continue
        left=summaries.pop(id(a),None)
        right=summaries.pop(id(b),None)
        if left is None or right is None:
            continue
        canonical=left[0] and right[0] and a.ref.count==split_size(node.ref.count)
        ordinary=1+left[1]+right[1]
        rebate=max(0,ordinary-bulk_size(node.ref,w,top)) if canonical else 0
        summaries[id(node)]=(canonical,ordinary-rebate)
        out.append((node,rebate))
    return out
