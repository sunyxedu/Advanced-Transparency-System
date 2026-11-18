"""Authenticated first/last events for slot sets in complete chronological trees."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from hash_replay_batch import ABSENT, Event, digest
from packed_digit_runs import require


def mask_bytes(mask):
    require(type(mask) is int and mask >= 0, "invalid slot mask")
    raw = mask.to_bytes((mask.bit_length()+7)//8, "little")
    return pack(">H", len(raw)) + raw


@dataclass(frozen=True, slots=True)
class Summary:
    mask: int
    root: bytes

    def encode(self):
        return mask_bytes(self.mask)+self.root


@dataclass(frozen=True, slots=True)
class Node:
    summary: Summary | None
    mask: int
    left: object = None
    right: object = None
    event: Event | None = None


def leaf(event,arity):
    require(type(event) is Event and type(event.slot) is int and 0 <= event.slot < arity and
            digest(event.old) and digest(event.new) and event.new != ABSENT, "invalid peak event")
    mask = 1 << event.slot
    h = sha256(b"PKEVENT1"+pack(">I",event.slot)+event.old+event.new).digest()
    return Node(Summary(mask,h),mask,event=event)


def join(left,right):
    mask = left.mask | right.mask
    # While preparing a write, the last leaf is implicit. Its hash is supplied
    # by the actual transition at verification and is never sent as a sibling.
    value = None
    if left.summary is not None and right.summary is not None:
        h = sha256(b"PKBRNCH1"+left.summary.encode()+right.summary.encode()).digest()
        value = Summary(mask,h)
    return Node(value,mask,left,right)


def opening(node,first,last,known_last=False):
    """Prune everything except the earliest/latest occurrence of each requested slot."""
    require((first|last) & ~node.mask == 0, "requested absent peak slot")
    if not (first or last or known_last):
        require(node.summary is not None,"hidden implicit event")
        return node.summary
    if node.left is None:
        return None if known_last else node.event
    first_left = first & node.left.mask
    last_right = last & node.right.mask
    return (opening(node.left,first_left,last ^ last_right),
            opening(node.right,first ^ first_left,last_right,known_last))


def open_tree(proof,height,arity,known_last=None):
    """Decode a pruned tree and authenticate every exposed branch and its child masks."""
    if type(proof) is Summary:
        require(type(proof.mask) is int and 0 < proof.mask and proof.mask.bit_length() <= arity
                and digest(proof.root), "invalid hidden temporal subtree")
        return Node(proof,proof.mask)
    if height == 0:
        require(proof is not None or known_last is not None, "missing temporal leaf")
        return leaf(known_last if proof is None else proof,arity)
    require(type(proof) is tuple and len(proof) == 2, "invalid temporal branch")
    return join(open_tree(proof[0],height-1,arity),
                open_tree(proof[1],height-1,arity,known_last))


def endpoints(tree,first,last):
    """Extract only answers forced by the verified masks, including a shared endpoint."""
    require((first|last) & ~tree.mask == 0, "missing endpoint slot")
    starts,ends = {},{}
    def visit(node,want_first,want_last):
        if not (want_first or want_last):
            return
        if node.event is not None:
            e = node.event
            if want_first:
                require(want_first == 1<<e.slot,"wrong first occurrence")
                starts[e.slot] = e.old
            if want_last:
                require(want_last == 1<<e.slot,"wrong last occurrence")
                ends[e.slot] = e.new
            return
        require(node.left is not None and node.right is not None,"opaque required endpoint")
        first_left = want_first & node.left.mask
        last_right = want_last & node.right.mask
        visit(node.left,first_left,want_last ^ last_right)
        visit(node.right,want_first ^ first_left,last_right)
    visit(tree,first,last)
    return starts,ends


def checked_join(arity,height,right,left_proof,right_proof,newest):
    """Authenticate exactly the same-slot links introduced by one carry."""
    left = open_tree(left_proof,height,arity)
    overlap = left.mask & right.mask
    if overlap:
        actual = open_tree(right_proof,height,arity,newest)
        require(actual.summary == right,"wrong right temporal subtree")
        _,ends = endpoints(left,0,overlap)
        starts,_ = endpoints(actual,overlap,0)
        require(ends == starts,"inconsistent cross-boundary slot update")
    else:
        require(right_proof is None,"unexpected disjoint-right opening")
    root = join(left,Node(right,right.mask)).summary
    return left.summary,root
