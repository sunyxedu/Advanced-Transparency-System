"""Conventional single-root binary Patricia baseline over the same 256-bit posting keys."""

from dataclasses import dataclass
from hashlib import sha256

from balance_radix import Head
from packed_digit_runs import require


EMPTY = sha256(b"BMEMPTY1").digest()


def direction(key,bit):
    return (key>>(255-bit))&1


def fork_hash(bit,left,right):
    return sha256(b"BMFORK01"+bytes([bit])+left+right).digest()


def lift(key,bit,child,sibling):
    return fork_hash(bit,sibling,child) if direction(key,bit) else fork_hash(bit,child,sibling)


@dataclass(frozen=True,slots=True)
class Leaf:
    key: int
    head: Head
    digest: bytes


@dataclass(frozen=True,slots=True)
class Branch:
    bit: int
    left: object
    right: object
    digest: bytes
    anchor: object = None
    anchor_depth: int = 0


def leaf(key,head):
    require(type(key) is int and 0 <= key < 1<<256 and type(head) is Head,"invalid binary leaf")
    return Leaf(key,head,sha256(b"BMLEAF01"+key.to_bytes(32,"big")+head.encode()[1:]).digest())


def branch(bit,left,right):
    return Branch(bit,left,right,fork_hash(bit,left.digest,right.digest))


@dataclass(frozen=True,slots=True)
class Path:
    occupant: int | None
    head: Head | None
    siblings: tuple

    def encode(self):
        if self.occupant is None:
            return b"\0"
        return (b"\1"+self.occupant.to_bytes(32,"big")+self.head.encode()[1:]+
                len(self.siblings).to_bytes(2,"big")+b"".join(bytes([bit])+sibling for bit,sibling in self.siblings))

    def open(self,root,key):
        require(type(key) is int and 0 <= key < 1<<256 and type(self.siblings) is tuple
                and len(self.siblings)<=256,"invalid binary opening")
        if self.occupant is None:
            require(self.head is None and not self.siblings and root == EMPTY,"incorrect empty binary root")
            return None
        value = leaf(self.occupant,self.head).digest
        prev = 256
        for bit,sibling in reversed(self.siblings):
            require(type(bit) is int and 0 <= bit < prev and type(sibling) is bytes and len(sibling)==32
                    and direction(self.occupant,bit)==direction(key,bit),"invalid binary route")
            value = lift(key,bit,value,sibling)
            prev = bit
        require(value == root,"incorrect binary root")
        return self.head if key==self.occupant else None


class Directory:
    def __init__(self):
        self.node = None

    @property
    def root(self):
        return self.node.digest if self.node is not None else EMPTY

    def _walk(self,key):
        node = self.node
        chain,proof = [],[]
        while type(node) is Branch:
            chain.append(node)
            child,side = (node.right,node.left) if direction(key,node.bit) else (node.left,node.right)
            proof.append((node.bit,side.digest))
            node = child
        return node,chain,Path(node.key if node else None,node.head if node else None,tuple(proof))

    def open(self,key):
        return self._walk(key)[2]

    def put(self,key,head):
        found,chain,path = self._walk(key)
        inserted = leaf(key,head)
        cut = len(chain)
        if found is not None and found.key != key:
            split = 256 - (found.key^key).bit_length()
            cut = next((i for i,n in enumerate(chain) if n.bit>split),len(chain))
            existing = found if cut==len(chain) else chain[cut]
            inserted = (branch(split,existing,inserted) if direction(key,split)
                        else branch(split,inserted,existing))
        for node in reversed(chain[:cut]):
            inserted = (branch(node.bit,node.left,inserted) if direction(key,node.bit)
                        else branch(node.bit,inserted,node.right))
        self.node = inserted
        return path
