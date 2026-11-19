"""Persistent binary slot tree with a bound occupancy bitmap and contracted unary edges."""

from dataclasses import dataclass
from hashlib import sha256

from hash_replay_batch import digest
from packed_digit_runs import require


EMPTY = sha256(b"LMEMPTY1").digest()


def divider(mask):
    lo = (mask & -mask).bit_length()-1
    hi = mask.bit_length()-1
    bit = (lo ^ hi).bit_length()-1
    return (hi>>bit)<<bit


def combine(left,right):
    if left is None:
        return right
    if right is None:
        return left
    return sha256(b"LMFORK01"+left+right).digest()


@dataclass(frozen=True, slots=True)
class Node:
    mask: int
    root: bytes
    left: object = None
    right: object = None


def fork(left,right):
    if left is None:
        return right
    if right is None:
        return left
    return Node(left.mask|right.mask,combine(left.root,right.root),left,right)


def put(node,slot,value):
    bit = 1<<slot
    if node is None:
        return Node(bit,value) if value is not None else None
    if node.mask == bit:
        return Node(bit,value) if value is not None else None
    before = (1<<divider(node.mask|bit))-1
    if not node.mask & before:
        return fork(Node(bit,value),node) if value is not None else node
    if not node.mask & ~before:
        return fork(node,Node(bit,value)) if value is not None else node
    if bit & before:
        return fork(put(node.left,slot,value),node.right)
    return fork(node.left,put(node.right,slot,value))


def root(node):
    return EMPTY if node is None else node.root


def mask_of(node):
    return 0 if node is None else node.mask


def from_slots(arity, values):
    """Build the same contracted slot tree with one node per occupied leaf and actual split."""
    mask = 0
    for slot, value in values.items():
        require(type(slot) is int and 0 <= slot < arity and digest(value),"invalid sparse slot")
        mask |= 1 << slot
    def build(part):
        if part.bit_count() == 1:
            return Node(part,values[part.bit_length()-1])
        lower = (1 << divider(part))-1
        return fork(build(part & lower),build(part & ~lower))
    return build(mask) if mask else None


def iter_slots(mask):
    while mask:
        bit = mask & -mask
        yield bit.bit_length()-1
        mask ^= bit


@dataclass(frozen=True, slots=True)
class Cut:
    values: tuple
    siblings: tuple


def prove(node,touched):
    values,siblings = [],[]
    def visit(part,current):
        if not part & touched:
            siblings.append(current.root)
        elif part.bit_count() == 1:
            if current is not None:
                values.append(current.root)
        else:
            below = (1<<divider(part))-1
            left,right = current,None
            if current is not None and current.mask & ~below:
                if current.mask & below:
                    left,right = current.left,current.right
                else:
                    left,right = None,current
            visit(part&below,left)
            visit(part&~below,right)
    if touched:
        visit(mask_of(node)|touched,node)
    return Cut(tuple(values),tuple(siblings))


def roots(bitmap,touched,before,after,siblings):
    """Rebuild both trees from the same untouched pieces, including insertion or erasure."""
    cursor = iter(siblings)
    def visit(part):
        if not part & touched:
            value = next(cursor,None)
            require(digest(value),"missing bitmap sibling")
            return value,value
        if part.bit_count() == 1:
            slot = part.bit_length()-1
            return before.get(slot),after.get(slot)
        below = (1<<divider(part))-1
        a,b = visit(part&below)
        c,d = visit(part&~below)
        return combine(a,c),combine(b,d)
    require(touched>0,"empty bitmap edit")
    a,b=visit(bitmap|touched)
    end = object()
    require(next(cursor,end) is end,"extra bitmap siblings")
    return EMPTY if a is None else a, EMPTY if b is None else b


def old_values(bitmap,touched,cut):
    require(type(cut) is Cut and type(cut.values) is tuple and type(cut.siblings) is tuple and
            len(cut.values)==(bitmap&touched).bit_count() and all(map(digest,cut.values)),"invalid bitmap cut")
    return dict(zip(iter_slots(bitmap&touched),cut.values,strict=True))


def verify_point(bitmap,expected,slot,value,siblings):
    bit = 1<<slot
    require(type(siblings) is tuple,"invalid bitmap opening")
    if bitmap & bit:
        require(digest(value),"missing bitmap value")
        known={slot:value}
        h,_=roots(bitmap,bit,known,known,siblings)
        require(h==expected,"wrong bitmap point root")
    else:
        require(value is None and not siblings,"unexpected absent-slot data")
