"""Sorted snapshot ranks and continuity-certified temporal peaks for a radix node."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from ct_cold_disclosure import TreeHash
from hash_replay_batch import ABSENT, Closing, Event, checked_rows, digest
from packed_digit_runs import require
from peak_endpoints import Node, Summary, checked_join, endpoints, join, leaf, mask_bytes, open_tree, opening
from rank_page_cover import Directory, boundary_siblings


EMPTY_STACK = Summary(0,sha256(b"PKSTACK0").digest())


def push(rest,height,root):
    h = sha256(b"PKSTACK1"+pack(">H",height)+root.encode()+rest.encode()).digest()
    return Summary(rest.mask|root.mask,h)


def snapshot(rows,retain=False):
    tree = Directory(TreeHash,retain)
    bitmap = 0
    for j,v in rows:
        bitmap |= 1<<j
        tree.append_leaf(v)
    return bitmap,tree


@dataclass(frozen=True, slots=True)
class Header:
    bitmap: int
    base: bytes
    pending: int
    touched: int
    stack: bytes

    @property
    def occupied(self):
        return self.bitmap.bit_count()

    def encode(self):
        return (mask_bytes(self.bitmap)+self.base+pack(">I",self.pending)
                +mask_bytes(self.touched)+self.stack)

    def seal(self):
        return sha256(b"PKTABLE1"+self.encode()).digest()

    def validate(self,arity):
        require(type(self.bitmap) is int and 0 <= self.bitmap < 1<<arity and
                type(self.touched) is int and 0 <= self.touched < 1<<arity and
                type(self.pending) is int and 0 <= self.pending < max(1,self.occupied)
                and self.touched.bit_count() <= self.pending and
                digest(self.base) and digest(self.stack) and (self.bitmap or self.base == TreeHash.empty)
                and (self.pending or self.stack == EMPTY_STACK.root) and bool(self.pending) == bool(self.touched),
                "invalid temporal table header")


def settled(rows):
    mask,tree = snapshot(rows)
    return Header(mask,tree.root(),0,0,EMPTY_STACK.root)


EMPTY = settled(())


@dataclass(frozen=True, slots=True)
class Carry:
    rest: Summary | None
    proofs: tuple  # (left view, right view) per carried height, smallest first.


def carries(pending):
    return (pending ^ (pending+1)).bit_length()-1


class Forest:
    """The prefix before each peak is retained so popping a suffix costs only its length."""
    def __init__(self):
        self.peaks = []
        self.roots = [EMPTY_STACK]
        self.count = 0

    def append(self,node):
        height = 0
        while self.peaks and self.peaks[-1][0] == height:
            node = join(self.peaks.pop()[1],node)
            self.roots.pop()
            height += 1
        self.peaks.append((height,node))
        self.roots.append(push(self.roots[-1],height,node.summary))
        self.count += 1

    def carry(self,slot):
        count = carries(self.count)
        bare = len(self.peaks)-count
        rest = self.roots[bare] if count and bare else None
        right = Node(None,1<<slot)
        proofs = []
        for _,left in reversed(self.peaks[bare:]):
            overlap = left.mask & right.mask
            proofs.append((opening(left,0,overlap),opening(right,overlap,0,True) if overlap else None))
            right = join(left,right)
        return Carry(rest,tuple(proofs))


def merge_one(arity,state,event,witness):
    count = carries(state.pending)
    require(type(witness) is Carry and type(witness.proofs) is tuple and len(witness.proofs) == count,
            "invalid peak carry count")
    remains = state.pending != (1<<count)-1
    if count and remains:
        require(type(witness.rest) is Summary and type(witness.rest.mask) is int and
                0 < witness.rest.mask < 1<<arity and digest(witness.rest.root),"missing old stack suffix")
        rest = witness.rest
    else:
        require(witness.rest is None,"unexpected stack suffix")
        rest = Summary(state.touched,state.stack) if count == 0 else EMPTY_STACK
    right = leaf(event,arity).summary
    left_roots = []
    for height,(lp,rp) in enumerate(witness.proofs):
        left,right = checked_join(arity,height,right,lp,rp,event)
        left_roots.append(left)
    old = rest
    for h in reversed(range(count)):
        old = push(old,h,left_roots[h])
    require(old == Summary(state.touched,state.stack),"old peak stack mismatch")
    new = push(rest,count,right)
    return Header(state.bitmap,state.base,state.pending+1,new.mask,new.root)


def update(arity,state,event,witness):
    state.validate(arity)
    if state.pending+1 < max(1,state.occupied):
        return merge_one(arity,state,event,witness)
    require(type(witness) is Closing and type(witness.events) is tuple and len(witness.events)==state.pending
            and type(witness.ranks) is tuple and len(witness.ranks)==state.pending+1, "invalid peak closure")
    rows = witness.union
    checked_rows(arity,rows,allow_absent=True)
    require(len(rows) <= state.occupied+state.pending+1,"too many closing slots")
    base = tuple((j,v) for j,v in rows if v != ABSENT)
    mask,tree = snapshot(base)
    require(mask==state.bitmap and tree.root()==state.base,"incorrect closing snapshot")
    values = [v for _,v in rows]
    forest = Forest()
    mask = 0
    for i,(e,rank) in enumerate(zip((*witness.events,event),witness.ranks,strict=True)):
        item = leaf(e,arity)
        require(type(rank) is int and 0 <= rank < len(rows) and rows[rank][0] == e.slot and
                values[rank] == e.old,"wrong closing transition")
        values[rank] = e.new
        if i < state.pending:
            forest.append(item)
            mask |= item.mask
    require(forest.roots[-1]==Summary(state.touched,state.stack) and mask==state.touched,
            "incorrect closing chronological roots")
    return settled(tuple((j,v) for (j,_),v in zip(rows,values,strict=True) if v != ABSENT))


@dataclass(frozen=True, slots=True)
class Point:
    siblings: tuple
    peaks: tuple
    rest: Summary | None = None


@dataclass(frozen=True, slots=True)
class ReadLeaf:
    old: bytes | None  # None uses the canonical empty child.
    new: bytes | None  # None uses the claimed output of this peak.


def read_view(view,slot,wanted,encode):
    if type(view) is Summary:
        return view
    if type(view) is tuple:
        require(len(view)==2,"invalid point-view branch")
        return tuple(read_view(v,slot,wanted,encode) for v in view)
    if encode:
        require(type(view) is Event and view.slot==slot,"wrong point-view event")
        return ReadLeaf(None if view.old==ABSENT else view.old,None if view.new==wanted else view.new)
    require(type(view) is ReadLeaf,"invalid point-view event")
    return Event(slot,ABSENT if view.old is None else view.old,wanted if view.new is None else view.new)


def verify_point(arity,state,slot,claimed,proof):
    state.validate(arity)
    require(type(slot) is int and 0 <= slot < arity and digest(claimed) and type(proof) is Point
            and type(proof.siblings) is tuple and type(proof.peaks) is tuple,"invalid peak-table lookup")
    bit = 1<<slot
    base = claimed
    if state.touched & bit:
        heights = [h for h in range(state.pending.bit_length()) if state.pending & (1<<h)]
        length = len(proof.peaks)
        require(0 < length <= len(heights),"incomplete temporal frontier")
        if length < len(heights):
            stack = proof.rest
            require(type(stack) is Summary and digest(stack.root) and type(stack.mask) is int and
                    0 < stack.mask < 1<<arity and not stack.mask & bit,"invalid skipped frontier prefix")
        else:
            require(proof.rest is None,"unexpected frontier prefix")
            stack = EMPTY_STACK
        opened = []
        for height,view in zip(heights[:length],reversed(proof.peaks),strict=True):
            node = open_tree(read_view(view,slot,base,False),height,arity)
            opened.append((height,node.summary))
            if node.mask & bit:
                first,last = endpoints(node,bit,bit)
                require(last[slot]==base,"stale value between temporal peaks")
                base = first[slot]
        require(opened[-1][1].mask & bit,"unused old temporal peak")
        for height,summary in reversed(opened):
            stack = push(stack,height,summary)
        require(stack == Summary(state.touched,state.stack),"incorrect temporal lookup")
    else:
        require(not proof.peaks and proof.rest is None,"unexpected temporal opening")
    if state.bitmap & bit:
        require(digest(base) and base!=ABSENT,"missing original slot")
        rank = (state.bitmap & (bit-1)).bit_count()
        path = boundary_siblings(rank+1,state.occupied)
        require(len(proof.siblings)==len(path) and all(map(digest,proof.siblings)),"bad snapshot path")
        root = base
        for (on_right,_,_),sibling in zip(reversed(path),proof.siblings,strict=True):
            root = TreeHash.join(sibling,root) if on_right else TreeHash.join(root,sibling)
        require(root==state.base,"snapshot rank mismatch")
    else:
        require(base == ABSENT and not proof.siblings,"incorrect missing slot")


def point(state,tree,forest,slot,claimed):
    bit = 1<<slot
    siblings = ()
    if state.bitmap & bit:
        rank = (state.bitmap & (bit-1)).bit_count()
        cut = tree.at(state.occupied)
        siblings = tuple(cut.subroot(start,size) for _,start,size in
                         reversed(boundary_siblings(rank+1,state.occupied)))
    peaks,rest = [],None
    if state.touched & bit:
        base = claimed
        for i in reversed(range(len(forest.peaks))):
            _,node = forest.peaks[i]
            selected = node.mask & bit
            view = opening(node,selected,selected)
            peaks.append(read_view(view,slot,base,True))
            if selected:
                first,_ = endpoints(node,bit,0)
                base = first[slot]
            if not forest.roots[i].mask & bit:
                rest = forest.roots[i] if i else None
                break
    return Point(siblings,tuple(reversed(peaks)),rest)
