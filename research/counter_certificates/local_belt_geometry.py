"""Public shared topology for a bounded MMB generation, independent of its payloads."""

from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256

from packed_digit_runs import require
from rfc_typed_belt import Item, Stream, TypedBelt, commitment, joined
from vindex_history import digest


@dataclass(frozen=True, slots=True)
class Shape:
    count: int
    perfect: bool
    left: int | None
    right: int | None


@lru_cache
def shapes(capacity):
    require(type(capacity) is int and capacity > 0, "invalid local generation capacity")
    belt = TypedBelt(Stream.PAYLOAD)
    roots, nodes, intern, known = [None], [], {}, {}
    def record(node):
        if node not in known:
            children = (record(node.left),record(node.right)) if node.left else (None,None)
            if children not in intern:
                intern[children] = len(nodes)
                nodes.append(Shape(node.item.count,node.item.perfect,*children))
            known[node] = intern[children]
        return known[node]
    for i in range(capacity):
        belt.append_leaf(sha256(i.to_bytes(4,"big")).digest())
        roots.append(record(belt._get(belt.manager.root)))
    return tuple(roots),tuple(nodes)


def point(belt, rank):
    node=belt._get(belt.manager.root)
    require(node is not None and 0<=rank<node.stop,"row outside live generation")
    path=[]
    while node.left:
        if rank < node.right.start:
            path.append(node.right.digest)
            node=node.left
        else:
            path.append(node.left.digest)
            node=node.right
    return tuple(reversed(path))


def recover(capacity, count, rank, leaf, path):
    require(type(rank) is int and 0<=rank<count<=capacity and digest(leaf) and type(path) is tuple,
            "invalid local point evidence")
    roots,nodes=shapes(capacity)
    shape=nodes[roots[count]]
    sides=[]
    while shape.left is not None:
        left,right=nodes[shape.left],nodes[shape.right]
        after=rank>=left.count
        sides.append((after,left if after else right))
        if after:
            rank-=left.count
        shape=right if after else left
    require(len(path)==len(sides) and all(map(digest,path)), "wrong local point length")
    item=Item(1,True,leaf)
    for (after,sibling),h in zip(reversed(sides),path,strict=True):
        other=Item(sibling.count,sibling.perfect,h)
        item=joined(Stream.PAYLOAD,other,item) if after else joined(Stream.PAYLOAD,item,other)
    return commitment(Stream.PAYLOAD,item)
