"""Produce authenticated batch-cut ranks by merging the old and incoming compressed tries."""

from dataclasses import dataclass

from ct_semantic_index import bit
from packed_digit_runs import require


def ordered_keys(keys):
    keys=list(keys)
    if len(keys)<=32:
        return sorted(keys)
    length=max(map(len,keys))
    sizes=[[] for _ in range(length+1)]
    for k in keys:
        sizes[len(k)].append(k)
    active=[]
    for at in reversed(range(length)):
        buckets=[[] for _ in range(94)]
        for seq in (sizes[at+1],active):
            for k in seq:
                buckets[k[at]-33].append(k)
        active=[k for group in buckets for k in group]
    return active


@dataclass(frozen=True,slots=True)
class Incoming:
    first: int
    stop: int
    depth: int | None
    left: object = None
    right: object = None


def incoming_tree(keys,different):
    stack=[]
    current=Incoming(0,1,None)
    for i in range(1,len(keys)):
        d=different(keys[i-1],keys[i])
        while stack and stack[-1][0]>d:
            cut,old=stack.pop()
            current=Incoming(old.first,current.stop,cut,old,current)
        stack.append((d,current))
        current=Incoming(i,i+1,None)
    while stack:
        cut,old=stack.pop()
        current=Incoming(old.first,current.stop,cut,old,current)
    return current


def mismatch(a,b,first,stop):
    for i in range(first//8,(stop+7)//8):
        x=a[i] if i<len(a) else (0 if i==len(a) else 255)
        y=b[i] if i<len(b) else (0 if i==len(b) else 255)
        delta=x^y
        if i==first//8:
            delta&=255>>(first%8)
        if i==stop//8 and stop%8:
            delta&=255<<(8-stop%8)
        if delta:
            return 8*i+8-delta.bit_length()
    return None


def reveal_anchor(old,visited,old_branch):
    while isinstance(old,old_branch):
        visited.add(old)
        old=old.left if old.left.anchor_cost<=old.right.anchor_cost else old.right
    visited.add(old)


def overlay(root, keys, old_branch, different):
    """Return exposed old nodes and (old rank, membership) for every sorted incoming key."""
    if not keys or root is None:
        return set(),[(0,False)]*len(keys)
    visited=set()
    # The extremes describe an entirely disjoint batch without building its trie.
    if isinstance(root,old_branch):
        below=keys[-1]<root.minimum and mismatch(root.minimum,keys[-1],0,root.split) is not None
        above=keys[0]>root.maximum and mismatch(root.minimum,keys[0],0,root.split) is not None
        if below or above:
            reveal_anchor(root,visited,old_branch)
            return visited,[(0 if below else root.leaves,False)]*len(keys)
    ranks=[None]*len(keys)
    work=[(root,incoming_tree(keys,different),0,0)]
    def place(group,rank):
        for i in range(group.first,group.stop):
            ranks[i]=(rank,False)
    while work:
        old,new,start,skip=work.pop()
        if not isinstance(old,old_branch):
            visited.add(old)
            for i in range(new.first,new.stop):
                k=keys[i]
                ranks[i]=(start+int(k>old.key),k==old.key)
            continue
        depth=old.split if new.depth is None else min(old.split,new.depth)
        diff=mismatch(old.minimum,keys[new.first],skip,depth)
        if diff is not None:
            before=bit(keys[new.first],diff)==0
            place(new,start if before else start+old.leaves)
            # One true descendant suffices to justify the compressed prefix.
            reveal_anchor(old,visited,old_branch)
        elif new.depth is None or old.split<new.depth:
            visited.add(old)
            if bit(keys[new.first],depth):
                work.append((old.right,new,start+old.left.leaves,depth+1))
            else:
                work.append((old.left,new,start,depth+1))
        elif new.depth<old.split:
            if bit(old.minimum,depth):
                place(new.left,start)
                work.append((old,new.right,start,depth+1))
            else:
                place(new.right,start+old.leaves)
                work.append((old,new.left,start,depth+1))
        else:
            visited.add(old)
            work.append((old.right,new.right,start+old.left.leaves,depth+1))
            work.append((old.left,new.left,start,depth+1))
    require(all(p is not None for p in ranks),'unassigned overlay rank')
    return visited,ranks
