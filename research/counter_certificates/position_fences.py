"""Verify adjacent published separators and ordered page reorganization with opaque subtrees."""

from dataclasses import dataclass
from hashlib import sha256

from check_dynamic_fusion_node import Node
from fusion_microtree import floor_rank
from hash_replay_batch import digest
from local_position_tape import Archive, Opening, Tape, verify
from packed_digit_runs import require


def pivot_hash(word_bits, key):
    require(type(key) is int and 0 <= key < 1 << word_bits, "key does not fit routing profile")
    return sha256(b"LPFENCE1" + word_bits.to_bytes(4, "big") +
                  key.to_bytes((word_bits+7)//8, "big")).digest()


@dataclass(frozen=True, slots=True)
class Bound:
    key: int
    proof: Opening


@dataclass(frozen=True, slots=True)
class Decision:
    rank: int
    left: Bound | None
    right: Bound | None


def verify_route(state, word_bits, key, decision, *, verify_jump=None):
    """Return the even gap or odd exact-pivot slot independently of the native locator."""
    require(type(state) is Tape and type(key) is int and 0 <= key < 1 << word_bits and
            type(decision) is Decision and type(decision.rank) is int and
            0 <= decision.rank <= state.size, "invalid ordered route")
    pos, left, right = decision.rank, decision.left, decision.right
    if pos:
        require(type(left) is Bound and left.key < key, "invalid lower fence")
        verify(state,pos-1,pivot_hash(word_bits,left.key),left.proof,verify_jump=verify_jump)
    else:
        require(left is None, "unexpected lower fence")
    if pos < state.size:
        require(type(right) is Bound and key <= right.key, "invalid upper fence")
        verify(state,pos,pivot_hash(word_bits,right.key),right.proof,verify_jump=verify_jump)
        return 2*pos + int(key == right.key)
    require(right is None, "unexpected upper fence")
    return 2*pos


class Fences:
    def __init__(self, profile, pivots):
        self.word_bits = profile.word.w
        self.keys = tuple(pivots)
        require(len(self.keys) <= profile.word.k and
                all(x < y for x,y in zip(self.keys,self.keys[1:])), "noncanonical separators")
        self.locator = Node(profile)
        self.log = Archive()
        for i, key in enumerate(self.keys):
            self.log.append(pivot_hash(self.word_bits,key))
            require(self.locator.insert(key,i), "duplicate routing key")

    def decision(self, key):
        i = floor_rank(self.locator,key,self.locator.keys.__getitem__)
        pos = i if i >= 0 and self.keys[i] == key else i+1
        left = Bound(self.keys[pos-1],self.log.open_cached(pos-1)[0]) if pos else None
        right = Bound(self.keys[pos],self.log.open_cached(pos)[0]) if pos < len(self.keys) else None
        return Decision(pos,left,right)


@dataclass(frozen=True, slots=True)
class Opaque:
    height: int
    root: bytes


@dataclass(frozen=True, slots=True)
class Page:
    height: int
    items: tuple
    children: tuple


def atoms(root, low=None, high=None):
    """Flatten exposed pages. Pin the interval, height and digest of each unopened subtree."""
    if type(root) is Opaque:
        require(type(root.height) is int and root.height >= 0 and digest(root.root),
                "invalid boundary subtree")
        yield ("subtree",low,high,root.height,root.root)
        return
    require(type(root) is Page and type(root.height) is int and root.height >= 0 and
            type(root.children) is tuple and type(root.items) is tuple and
            len(root.children) == (len(root.items)+1 if root.height else 0),
            "invalid exposed ordered page")
    previous = low
    for i, (key, value) in enumerate(root.items):
        require(type(key) is int and digest(value) and (previous is None or previous < key)
                and (high is None or key < high), "unsorted or out-of-range page value")
        if root.height:
            child = root.children[i]
            require(type(child) in (Page,Opaque) and child.height+1 == root.height,
                    "wrong child level")
            yield from atoms(child,previous,key)
        yield ("item",key,value)
        previous = key
    if root.height:
        child = root.children[-1]
        require(type(child) in (Page,Opaque) and child.height+1 == root.height, "wrong child level")
        yield from atoms(child,previous,high)


def preserves_contents(before, after, low=None, high=None):
    """Inputs are the exposed neighborhood of two independently authenticated roots."""
    from itertools import zip_longest
    end = object()
    require(all(x == y for x,y in zip_longest(atoms(before,low,high),atoms(after,low,high),
                                              fillvalue=end)), "ordered reorganization changed contents")
