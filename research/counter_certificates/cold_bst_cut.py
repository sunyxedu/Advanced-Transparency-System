"""One existing-key change from one authenticated ordered root and a cold connected cut."""

from external_prefix_caps import decode, encode
from ordered_catalog_receipt import _decode, _encode, digest
from ordered_catalog_splice import leaf, parent
from packed_digit_runs import require


MAXIMUM = (1 << 64)-1


def name(rank):
    require(type(rank) is int and 0 <= rank <= MAXIMUM, 'invalid fixed key rank')
    return rank.to_bytes(8,'big')


def encode_shape(root, stops):
    """Preorder fork flags for the reassembly. The fragment order is implicit and committed."""
    wire = bytearray()
    todo = [root]
    i = 0
    while todo:
        v = todo.pop()
        if not i%8:
            wire.append(0)
        if v not in stops:
            require(v.left is not None and v.right is not None, 'incomplete new fringe')
            wire[-1] |= 1 << (i%8)
            todo.extend((v.right,v.left))
        i += 1
    return bytes(wire)


def issue(old, new, old_stops, new_stops):
    """The caller selects compatible old fragments in the two native trees, including the point leaf."""
    return encode([b'BSTcut01',_encode([old],old_stops),encode_shape(new,new_stops)])


def verify(old_root, rank, new_value, witness, *, expected_old=None, expected_new=None):
    """The source separately authorizes the replacement value and the already registered old root."""
    key = name(rank)
    require(rank != MAXIMUM and type(new_value) is bytes and len(new_value) == 32,
            'unlicensed sentinel change or invalid value')
    tag,cut,shape = decode(witness)
    require(tag == b'BSTcut01' and type(shape) is bytes, 'invalid ordered update envelope')
    _, pieces = _decode([old_root],cut)[0]
    n = len(pieces)
    count = 2*n-1
    require(n >= 2 and len(shape) == (count+7)//8 and
            (not count%8 or not shape[-1] >> (count%8)), 'incorrect new connected tree extent')
    targets = [i for i,p in enumerate(pieces) if p.head.n == 1 and p.head.lo == (key,0)]
    require(len(targets) == 1, 'registered point was not exposed as an original leaf')
    target = targets[0]
    old_value = pieces[target].head.body
    require(old_value != new_value and (expected_old is None or expected_old == old_value),
            'unproved prior value or unchanged update')
    pieces[target] = leaf(key,0,new_value)
    next_leaf = n
    stack = []
    for i in reversed(range(count)):
        if shape[i//8] >> (i%8)&1:
            require(len(stack) >= 2, 'missing ordered reassembly frontier')
            left,right = stack.pop(),stack.pop()
            stack.append(parent(left,right))
        else:
            require(next_leaf > 0, 'surplus ordered update terminal')
            next_leaf -= 1
            stack.append(pieces[next_leaf])
    require(len(stack) == 1 and next_leaf == 0, 'incomplete ordered reassembly')
    new_root = digest(stack[0])
    require(expected_new is None or new_root == expected_new, 'unexpected updated root')
    return new_root,old_value,n-1
