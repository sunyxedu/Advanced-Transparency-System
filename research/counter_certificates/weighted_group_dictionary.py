"""A key-ordered graft of fixed posting histories, with authenticated ranks for adjacent absence guards."""

from bisect import bisect_left
from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from alphabetic_group_history import History
from compact_manifest_projection import natural
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from packed_digit_runs import require


@dataclass(frozen=True,slots=True)
class Node:
    count:int
    root:bytes
    children:tuple=()


def branch(n,left,m,right):
    return sha256(b"ASbranch"+pack(">Q",n)+left+pack(">Q",m)+right).digest()


def join(left,right):
    return Node(left.count+right.count,branch(left.count,left.root,right.count,right.root),(left,right))


def tree(items):
    h=History(join)
    for digest,height in items:
        h.append(Node(1,digest),height)
    return h.root()


def root(node):
    return node.root if node is not None else TreeHash.empty


def marker(n,left):
    canonical=1<<((n-1).bit_length()-1)
    return 0 if left==canonical else left


def prove(node,positions):
    """Ranks of disclosed keys are public inputs to the subtree cover."""
    if not positions:
        return b""
    data=bytearray()
    todo=[(node,0,0,len(positions))]
    while todo:
        x,base,lo,hi=todo.pop()
        if lo==hi:
            data.extend(x.root)
        elif x.count>1:
            a,b=x.children
            data.extend(varint(marker(x.count,a.count)))
            mid=bisect_left(positions,base+a.count,lo,hi)
            todo.extend(((b,base+a.count,mid,hi),(a,base,lo,mid)))
    return bytes(data)


def read(count,positions,r,leaf):
    require(positions and positions[-1]<count,"missing ordered dictionary opening")
    todo=[(count,0,0,len(positions))]
    stack=[]
    while todo:
        item=todo.pop()
        if item is None:
            m,b=stack.pop()
            n,a=stack.pop()
            stack.append((n+m,branch(n,a,m,b)))
            continue
        n,start,lo,hi=item
        if lo==hi:
            stack.append((n,r.take(32)))
        elif n==1:
            stack.append((1,leaf(start)))
        else:
            split=natural(r)
            w=split or 1<<((n-1).bit_length()-1)
            require(0<w<n and split==marker(n,w),"invalid native alphabetic split")
            mid=bisect_left(positions,start+w,lo,hi)
            todo.extend((None,(n-w,start+w,mid,hi),(w,start,lo,mid)))
    return stack[0][1]
