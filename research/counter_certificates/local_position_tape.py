"""Known-position tail openings in a delayed forest with two cells per height."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

import bitmap_merkle as bm
from ct_cold_disclosure import TreeHash
from hash_replay_batch import ABSENT,digest
from packed_digit_runs import require
from peak_endpoints import mask_bytes
from rank_page_cover import Directory


@dataclass(frozen=True, slots=True)
class Record:
    slot: int
    first: bytes
    last: bytes

    def hash(self,arity):
        require(type(self.slot) is int and 0 <= self.slot < arity and digest(self.first) and
                digest(self.last) and self.last!=ABSENT,"invalid local version")
        return sha256(b"LPRECORD"+pack(">I",self.slot)+self.first+self.last).digest()


@dataclass(frozen=True, slots=True)
class Tape:
    size: int
    mask: int
    root: bytes

    def encode(self):
        return pack(">I",self.size)+mask_bytes(self.mask)+self.root


EMPTY = Tape(0,0,bm.EMPTY)


def released(size,height):
    delay = (1<<(height-1))-1 if height else 0
    return max(0,(size-delay)>>height)


def live(size,height,index):
    return 2*released(size,height+1) <= index < released(size,height)


def address(height,index):
    return 2*height+(index&1)


def promotion(size):
    next_tick = size+1
    height = (next_tick & -next_tick).bit_length()
    end = next_tick-(1<<(height-1))
    return (height,(end>>height)-1) if end else None


def edited_slots(size):
    merge = promotion(size)
    result = 1<<address(0,size-1)
    if merge is not None:
        height,index = merge
        result |= (3<<(2*(height-1))) | (1<<address(height,index))
    return result


def append(state,value,cut):
    require(type(state) is Tape and type(state.size) is int and 0<=state.size<2**32-1 and
            digest(state.root) and digest(value),"invalid tape append")
    size = state.size+1
    touched = edited_slots(size)
    before = bm.old_values(state.mask,touched,cut)
    after = before.copy()
    slot = address(0,size-1)
    require(slot not in before,"occupied new leaf position")
    after[slot] = value
    merge = promotion(size)
    if merge is not None:
        height,index = merge
        left = address(height-1,2*index)
        parent = address(height,index)
        require(left in after and left+1 in after and parent not in after,"invalid scheduled children")
        after[parent] = TreeHash.join(after.pop(left),after.pop(left+1))
    old,new = bm.roots(state.mask,touched,before,after,cut.siblings)
    require(old==state.root,"unbound old positional frontier")
    mask = (state.mask & ~touched) | sum(1<<p for p in after)
    return Tape(size,mask,new)


def ascend(value,rank,siblings):
    for h in siblings:
        require(digest(h),"invalid positional sibling")
        value = TreeHash.join(h,value) if rank&1 else TreeHash.join(value,h)
        rank >>= 1
    return value


@dataclass(frozen=True,slots=True)
class Jump:
    lower: int
    upper: int
    block: int
    bottom: bytes
    top: bytes

    def encode(self):
        require(type(self.lower) is int and type(self.upper) is int and 0<=self.lower<self.upper<=31
                and type(self.block) is int and 0<=self.block<1<<(self.upper-self.lower)
                and digest(self.bottom) and digest(self.top),"invalid immutable path statement")
        return b"LPJUMP01"+pack(">BBI",self.lower,self.upper,self.block)+self.bottom+self.top


@dataclass(frozen=True,slots=True)
class Opening:
    height: int
    path: tuple
    frontier: tuple
    top: bytes | None = None

    def encode(self):
        return (bytes([self.height,len(self.path)])+b"".join(self.path)
                +(self.top or b"")+b"".join(self.frontier))


def verify(state,index,value,proof,*,verify_jump=None):
    require(type(state) is Tape and type(index) is int and 0<=index<state.size and digest(value) and
            type(proof) is Opening and type(proof.height) is int and 0<=proof.height<state.size.bit_length()
            and type(proof.path) is tuple and type(proof.frontier) is tuple,"invalid positional opening")
    height = proof.height
    i = index>>height
    cell = address(height,i)
    require(live(state.size,height,i) and state.mask & (1<<cell),"not the current positional block")
    sub = ascend(value,index,proof.path)
    if proof.top is None:
        require(len(proof.path)==height,"incorrect positional proof height")
    else:
        lo = len(proof.path)
        require(verify_jump is not None and lo<height,"unapproved position shortcut")
        claim = Jump(lo,height,(index % (1<<height)) >> lo,sub,proof.top)
        verify_jump(claim.encode())
        sub = proof.top
    bm.verify_point(state.mask,state.root,cell,sub,proof.frontier)


class Archive:
    def __init__(self):
        self.tree = Directory(TreeHash,True)
        self.frontier = None
        self.state = EMPTY

    def append(self,value):
        size = self.state.size+1
        cut = bm.prove(self.frontier,edited_slots(size))
        state = append(self.state,value,cut)
        self.tree.append_leaf(value)
        self.frontier = bm.put(self.frontier,address(0,size-1),value)
        merge = promotion(size)
        if merge is not None:
            h,i = merge
            for cell in (address(h-1,2*i),address(h-1,2*i+1)):
                self.frontier = bm.put(self.frontier,cell,None)
            self.frontier = bm.put(self.frontier,address(h,i),self.tree.layers[h][i])
        require(state.mask==bm.mask_of(self.frontier) and state.root==bm.root(self.frontier),
                "positional frontier archive diverged")
        self.state = state
        return cut

    def open(self,index,lower=None):
        size = self.state.size
        require(type(index) is int and 0<=index<size,"position outside local tape")
        h = next(h for h in range(size.bit_length()) if live(size,h,index>>h))
        cell = address(h,index>>h)
        path = tuple(self.tree.layers[k][(index>>k)^1] for k in range(h))
        siblings = bm.prove(self.frontier,1<<cell).siblings
        if lower is None or lower>=h:
            return Opening(h,path,siblings),None
        require(type(lower) is int and lower>=0,"invalid shortcut depth")
        top = self.tree.layers[h][index>>h]
        bottom = self.tree.layers[lower][index>>lower]
        claim = Jump(lower,h,(index%(1<<h))>>lower,bottom,top)
        return Opening(h,path[:lower],siblings,top),(claim,path[lower:])
