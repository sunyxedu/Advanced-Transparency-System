"""Typed native hashes and ordered directory cuts for one simultaneous slot batch."""

from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256
from struct import pack

from backward_radix_rows import digit_layout


NIL = sha256(b"SpNil001").digest()
TAB = b"SpTab001"
COL = b"SpCol001"
LIMIT = 1 << 64
LEAF, BRANCH, SPINE_EXIT, SPINE_THROUGH = range(4)


def require(test, message):
    if not test:
        raise ValueError(message)


def uint(x):
    return type(x) is int and 0 <= x < LIMIT


def word(x):
    return type(x) is bytes and len(x) == 32


def join(tag, left, right):
    return sha256(tag + left + right).digest()


def leaf(epoch, slot, body):
    return sha256(b"SpLeaf01" + pack(">QQ", epoch, slot) + body).digest()


def fork(epoch, top, prefix, table):
    return sha256(b"SpFork01" + pack(">QQQ", epoch, top, prefix) + table).digest()


def spine(epoch, top, bottom, sample, child, columns):
    return sha256(b"SpPath01" + pack(">QQQQ", epoch, top, bottom, sample) + child + columns).digest()


@dataclass(frozen=True, slots=True)
class Head:
    epoch: int
    slots: int
    profile: int
    token: bytes

    def __post_init__(self):
        require(uint(self.epoch) and uint(self.slots) and type(self.profile) is int and
                1 <= self.profile <= 64 and word(self.token), "invalid publication scope")
        require(self.slots or self.token == NIL, "a zero-slot root must be empty")

    @property
    def root(self):
        return sha256(b"SpHead01" + pack(">QQQ", self.epoch, self.slots, self.profile) + self.token).digest()

    def wire(self):
        return [self.epoch, self.slots, self.profile, self.token]


@lru_cache(maxsize=512)
def geometry(bits, profile):
    layout = digit_layout(1 if bits <= 1 else (1 << (bits-1))+1, profile)
    return layout, tuple(z for z, _ in layout) + (sum(v for _, v in layout),)


def layout_for(slots, profile):
    if not slots:
        return (), (0,)
    return geometry(max(1,(slots-1).bit_length()),profile)


@lru_cache(maxsize=128)
def column_shape(size):
    require(size > 0, "empty spine catalogue")
    return size


def column_split(start, n, tail):
    band=max(1,start)
    if tail and band<n:
        return band,True
    return 1<<((n-1).bit_length()-1),False


def directory(shape, values, combine, selected=()):
    chosen = set(selected)
    def visit(start,n,tail):
        if n==1:
            return values[start], start in chosen, []
        k, next_tail=column_split(start,n,tail)
        a, a_open, left = visit(start,k,False)
        b, b_open, right = visit(start+k,n-k,next_tail)
        if a_open or b_open:
            left = left if a_open else [a]
            right = right if b_open else [b]
        return combine(COL,a,b), a_open or b_open, left+right
    digest, _, proof = visit(0,shape,True)
    return digest, proof


def recover_columns(shape, known, proof, combine=join):
    require(known and all(word(v) for v in known.values()) and all(word(v) for v in proof),
            "incomplete spine level opening")
    ids=iter(sorted(known))
    cursor=next(ids)
    require(cursor>=0,"negative column index")
    it=iter(proof)
    def visit(start,n,tail):
        nonlocal cursor
        if cursor is None or cursor>=start+n:
            side=next(it,None)
            require(word(side),"missing spine directory sibling")
            return side
        if n==1:
            require(cursor==start,"incorrect opened column")
            cursor=next(ids,None)
            return known[start]
        k, next_tail=column_split(start,n,tail)
        return combine(COL,visit(start,k,False),visit(start+k,n-k,next_tail))
    root = visit(0,shape,True)
    require(cursor is None and next(it,None) is None,"surplus spine directory fields")
    return root


@lru_cache(maxsize=65)
def empty(height):
    if not height:
        return NIL
    value=empty(height-1)
    return join(TAB,value,value)


def table_cut(bits, indices, subroot):
    ids=tuple(sorted(indices));n=1<<bits
    require(ids and len(set(ids))==len(ids) and 0<=ids[0]<=ids[-1]<n,"invalid table cut positions")
    from bisect import bisect_left
    def walk(start,size,lo,hi):
        if lo==hi:
            out.append(subroot(start,size))
        elif size>1:
            half=size//2
            m=bisect_left(ids,start+half,lo,hi)
            walk(start,half,lo,m);walk(start+half,half,m,hi)
    out=[]
    walk(0,n,0,len(ids))
    return out


def recover_table(bits, known, proof, combine=join):
    from bisect import bisect_left
    ids=tuple(sorted(known));n=1<<bits
    require(ids and 0<=ids[0]<=ids[-1]<n and all(word(v) for v in known.values()) and
            all(word(v) for v in proof),"invalid certified table fields")
    it=iter(proof)
    def walk(start,size,lo,hi):
        if lo==hi:
            value=next(it,None);require(word(value),"missing table sibling");return value
        if size==1:
            return known[start]
        half=size//2;m=bisect_left(ids,start+half,lo,hi)
        return combine(TAB,walk(start,half,lo,m),walk(start+half,half,m,hi))
    root=walk(0,n,0,len(ids))
    require(next(it,None) is None,"surplus table sibling")
    return root
