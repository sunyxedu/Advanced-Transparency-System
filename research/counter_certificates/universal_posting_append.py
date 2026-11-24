"""A reusable native append opening whose exact future capacity follows from its old evidence."""

from dataclasses import dataclass

from compact_manifest_projection import natural
from ct_cold_disclosure import TreeHash
from length_hidden_append import check_suffix
from monotone_graph import Reader
from optimal_posting_guards import make as guard_proof,read_peaks
from ordinal_posting_guards import possible_heights
from packed_digit_runs import require
from vindex_history import fold,leaf,uint


def insert(stack,value):
    node=leaf(value)
    h=0
    while stack and stack[-1][0]==h:
        node=TreeHash.join(stack.pop()[1],node)
        h+=1
    stack.append((h,node))


def make(cut,positions,k,*,start=0,counted=False):
    """Target k future positions, or authenticate the full count for unlimited future updates."""
    return guard_proof(cut,positions,k,counted=counted,ordinal_start=start,universal=True)


@dataclass(frozen=True,slots=True)
class Opening:
    start:int
    old_end:int
    old_root:bytes|None
    last:int|None
    heights:tuple
    peaks:tuple
    max_appends:int|None

    @property
    def known_count(self):
        if self.old_root is None:
            return 0
        if self.max_appends is None:
            return 1+sum(1<<h for h in self.heights)
        return None

    def resume(self):
        stack=list(zip(self.heights,self.peaks,strict=True))
        if self.last is not None:
            insert(stack,self.last)
        return Continuation(self.start,self.old_end,self.old_root,self.max_appends,stack)

    def roots(self,new_end,positions,cutoffs):
        """Return exact original heads at the requested nondecreasing suffix counts, including zero."""
        new=check_suffix(self.old_root,self.start,self.old_end,new_end,positions,b'')
        require(self.max_appends is None or len(new)<=self.max_appends,'suffix exceeds the certified append capacity')
        require(all(uint(k) and k<=len(new) for k in cutoffs) and
                all(cutoffs[i-1]<=cutoffs[i] for i in range(1,len(cutoffs))),'invalid suffix count calendar')
        stack=self.resume().stack
        at=0
        current=self.old_root
        result=[]
        for k in cutoffs:
            if at<k:
                for i in range(at,k):
                    insert(stack,new[i])
                current=fold([node for _,node in stack])
                at=k
            result.append(current)
        return result


@dataclass(slots=True)
class Continuation:
    """Live client state after the original opening. No old ordinal sequence is retained."""
    start:int
    raw_end:int
    root:bytes|None
    remaining:int|None
    stack:list

    def advance(self,new_end,positions):
        new=check_suffix(self.root,self.start,self.raw_end,new_end,positions,b'')
        require(self.remaining is None or len(new)<=self.remaining,'additional old proof required')
        if new:
            stack=self.stack.copy()
            for value in new:
                insert(stack,value)
            self.root=fold([node for _,node in stack])
            self.stack=stack
            if self.remaining is not None:
                self.remaining-=len(new)
        self.raw_end=new_end
        return self.root


def decode(start,old_end,packet):
    """Derive both the old digest and its certified capacity. The caller must bind the old digest."""
    require(uint(start) and uint(old_end) and start<=old_end and type(packet) is bytes,'invalid old raw scope')
    if not packet:
        return Opening(start,old_end,None,None,(),(),None)
    src=Reader(packet)
    require(src.take(4)==b'UPA1','invalid reusable append opening')
    last=natural(src)
    m=src.number(1)
    require(start<=last<old_end and m<=(last-start).bit_length(),'invalid old right spine')
    peaks,guards,ends=read_peaks(src,m,start,last)
    shape=possible_heights(guards,start,last,ends)
    require(shape is not None,'old ordinal and depth evidence disagree')
    heights,fixed=shape
    capacity=None
    tail=0
    for h,exact in reversed(list(zip(heights,fixed,strict=True))):
        if not exact:
            capacity=(1<<h)-tail-1
            break
        tail+=1<<h
    return Opening(start,old_end,fold([*peaks,leaf(last)]),last,tuple(heights),tuple(peaks),capacity)


def open_old(old_root,start,old_end,packet):
    opening=decode(start,old_end,packet)
    require(opening.old_root==old_root,'reusable proof does not authenticate the old native root')
    return opening
