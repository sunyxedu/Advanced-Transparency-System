"""Merge two previously authenticated ordered catalogues by reusing complete original subtrees."""

from dataclasses import dataclass, field
from hashlib import sha256

from ct_semantic_index import varint
from packed_digit_runs import require


def coord_bytes(c):
    k,p = c
    require(type(k) is bytes and type(p) is int and 0 <= p < 1 << 64, 'invalid original catalogue coordinate')
    return varint(len(k))+k+p.to_bytes(8,'big')


@dataclass(frozen=True,slots=True)
class Head:
    n: int
    height: int
    lo: tuple
    hi: tuple
    body: bytes
    digest: bytes = field(init=False,compare=False)

    def __post_init__(self):
        require(type(self.n) is int and type(self.height) is int and 1 <= self.n < 1 << 64
                and (self.n-1).bit_length() <= self.height < self.n
                and ((self.n == 1 and self.lo == self.hi) or (self.n > 1 and self.lo < self.hi))
                and type(self.body) is bytes and len(self.body) == 32, 'invalid catalogue header')
        lo = coord_bytes(self.lo)
        hi = coord_bytes(self.hi) if self.n > 1 else b''
        payload = b'ATS-sort-head-v1\0'+varint(self.n)+varint(self.height)+lo+hi+self.body
        object.__setattr__(self,'digest',sha256(payload).digest())


@dataclass(frozen=True,eq=False,slots=True)
class Node:
    head: Head
    left: object = None
    right: object = None


def leaf(key,ordinal,raw_digest):
    return Node(Head(1,0,(key,ordinal),(key,ordinal),raw_digest))


def parent(a,b):
    x,y = a.head,b.head
    require(x.hi < y.lo, 'catalogue children are out of order or duplicate a source coordinate')
    body = sha256(b'ATS-sort-children-v1\0'+x.digest+y.digest).digest()
    return Node(Head(x.n+y.n,1+max(x.height,y.height),x.lo,y.hi,body),a,b)


def balanced(nodes):
    if not nodes:
        return None
    def rec(i,j):
        if j == i+1:
            return nodes[i]
        m = (i+j)//2
        return parent(rec(i,m),rec(m,j))
    return rec(0,len(nodes))


def coarsest(left,right,*,on_split=None):
    """The lesser remaining minimum permits an emission or certifies a required split."""
    queues = [[left] if left is not None else [],[right] if right is not None else []]
    pieces = []
    while all(queues):
        a,b = (q[-1].head for q in queues)
        require(a.lo != b.lo, 'catalogues share an original coordinate')
        side = int(a.lo > b.lo)
        v = queues[side].pop()
        peer = queues[1-side][-1]
        if v.head.hi < peer.head.lo:
            pieces.append((side,v))
        else:
            require(v.left is not None and v.right is not None, 'unresolved interacting source leaf')
            if on_split is not None:
                on_split(v)
            queues[side].extend((v.right,v.left))
    for side,q in enumerate(queues):
        pieces.extend((side,v) for v in reversed(q))
    return pieces


def aligned_end(cursor,height):
    width = 1 << height
    return ((cursor+width-1) >> height << height)+width


def assemble(pieces):
    """Minimize the maximum final leaf depth for a fixed ordered list of opaque subtrees."""
    if not pieces:
        return None
    end = 0
    stack = []
    boundaries = []
    previous = None
    for v in pieces:
        h = v.head.height
        end = aligned_end(end,h)
        start = end-(1 << h)
        if previous is not None:
            cut = (previous^start).bit_length()
            while boundaries and boundaries[-1] < cut:
                b = stack.pop()
                stack[-1] = parent(stack[-1],b)
                boundaries.pop()
            require(not boundaries or boundaries[-1] > cut, 'duplicate dyadic split on one path')
            boundaries.append(cut)
        stack.append(v)
        previous = start
    while len(stack) > 1:
        b = stack.pop()
        stack[-1] = parent(stack[-1],b)
    root = stack[0]
    require(root.head.height == (end-1).bit_length(), 'alphabetic height differs from first-fit capacity')
    return root


def splice(left,right):
    pieces = coarsest(left,right)
    return assemble([v for _,v in pieces]),pieces
