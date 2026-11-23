"""Bind remaining exact or complementary positions to an already authenticated native per-key group root."""

from bisect import bisect_left,bisect_right
from io import BytesIO
from struct import unpack
from checkpoint_buffer import compact_ref
import nested_postings as native
from packed_digit_runs import require
from rank_page_cover import split_size


def status(r,p):
    if p<r.first or p>r.last:return False
    if p in (r.first,r.last) or r.count==r.last-r.first+1:return True
    return False if r.count==2 else None


def prove(root,claims):
    """Only visit nodes where a requested bit in the interior cannot be inferred from its supplied header."""
    points=sorted(claims)
    def needed(r):
        if r.count<=2 or r.count==r.last-r.first+1:return False
        return bisect_right(points,r.first)<bisect_left(points,r.last)
    if not needed(root.ref):return b''
    result=bytearray()
    def traverse(node):
        if not needed(node.ref):
            result.extend(compact_ref(node.ref));return
        result.append(2);l,r=node.children;traverse(l);traverse(r)
    traverse(root)
    return bytes(result)


def read(root,claims,proof):
    front=[]
    if proof:
        stream=BytesIO(proof)
        def take(n):
            b=stream.read(n);require(len(b)==n,'incomplete tied native group witness');return b
        def traverse(depth):
            require(depth<65,'bad native group depth')
            tag=take(1)[0]
            if tag==2:
                l=traverse(depth+1);r=traverse(depth+1);v=native.join(l,r)
                require(l.count==split_size(v.count),'invalid native rank split')
                return v
            if tag==0:
                p=int.from_bytes(take(8),'big');v=native.Ref(p,p,1,take(32))
            else:
                require(tag==1,'invalid tied occurrence tag')
                v=native.Ref(*unpack('>QQQ32s',take(56)));require(v.count>1,'noncanonical interior header')
            v.encode();front.append(v);return v
        require(traverse(0)==root and not stream.read(1),'wrong native query root')
    else:front=[root]
    starts=[v.first for v in front]
    for p,value in claims.items():
        require(type(value) is bool and type(p) is int and p>=0,'bad original membership claim')
        j=bisect_right(starts,p)-1
        actual=False if j<0 else status(front[j],p)
        require(actual is not None and actual==value,'unestablished tied position')
    return tuple(front)
