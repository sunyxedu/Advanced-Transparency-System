"""Choose authenticated original subtree operands and reconstruct literal raw proofs at arbitrary RFC cuts."""

from bisect import bisect_left
from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import split_size


@dataclass(frozen=True,slots=True)
class Plan:
    anchors: tuple
    joins: tuple
    words: tuple
    cost: int


def coordinates(n, items):
    require(type(n) is int and 0<=n<1<<64 and all(type(i) is int and 0<=i<n for i in items)
            and list(items)==sorted(set(items)),'invalid original positions')


def checked_span(n, span):
    require(len(span)==2,'invalid anchor coordinates')
    target,length=span
    require(type(target) is int and type(length) is int and length>0 and 0<=target<=n-length,
            'outside original checkpoint')
    lo,size=0,n
    while size>length:
        pivot=split_size(size)
        if target<lo+pivot:
            size=pivot
        else:
            lo,size=lo+pivot,size-pivot
    require((lo,size)==(target,length),'span is not a native original subtree')


def optimize(n, targets, *, anchor_cost=1, word_cost=1, join_cost=0, fixed=None):
    """When fixed is supplied every listed operand must be reproduced for the held list commitment."""
    coordinates(n,targets)
    require(min(anchor_cost,word_cost,join_cost)>=0,'negative resource price')
    if not n:
        require(not fixed,'nonempty anchors for genesis')
        return Plan((),(),(),0)
    mandatory=set() if fixed is None else {tuple(s) for s in fixed}
    for span in mandatory:
        checked_span(n,span)
    if fixed is not None:
        require(len(mandatory)==len(fixed),'duplicate certified operands')
    marks=sorted(set(targets)|{lo for lo,_ in mandatory})
    positives=set(targets)
    root=(0,n)
    actions={}

    def visit(lo,size,begin,end):
        key=(lo,size)
        required=key in mandatory
        held=key==root
        def install(parent):
            if parent or held or required:
                return 0
            return anchor_cost if fixed is None else float('inf')
        def omit(parent):
            return word_cost if (parent or required) and not held else 0
        if size==1 or begin==end:
            if size==1 and lo in positives:
                actions[key]=(True,True)
                return (install(False),0)
            actions[key]=(False,False)
            return (omit(False),omit(True))
        cut=split_size(size)
        mid=bisect_left(marks,lo+cut,begin,end)
        left=visit(lo,cut,begin,mid)
        right=visit(lo+cut,size-cut,mid,end)
        costs=[];select=[]
        for parent in (False,True):
            opened=install(parent)+join_cost+left[1]+right[1]
            closed=omit(parent)+left[0]+right[0]
            select.append(opened<=closed)
            costs.append(min(opened,closed))
        actions[key]=tuple(select)
        return costs

    price=visit(0,n,0,len(marks))[0]
    anchors=set(mandatory);joins=[];words=[]
    def emit(lo,size,parent):
        key=lo,size
        expanded=actions[key][parent]
        if expanded:
            if not parent and key!=root:
                anchors.add(key)
            if size>1:
                joins.append(key)
        elif (parent or key in mandatory) and key!=root:
            words.append(key)
        if size>1:
            left=split_size(size)
            if (lo,left) in actions:
                emit(lo,left,expanded)
                emit(lo+left,size-left,expanded)
    emit(0,n,False)
    require(price!=float('inf') and (fixed is None or anchors==mandatory),'unlicensed schedule')
    expected=word_cost*len(words)+join_cost*len(joins)
    if fixed is None:expected+=anchor_cost*len(anchors)
    require(price==expected,'inconsistent issued native price')
    return Plan(tuple(sorted(anchors)),tuple(joins),tuple(words),price)


def anchor_digest(n, spans, digest):
    """A separately licensed operand list for a key. Checkpoint size and every position are bound."""
    h=sha256(b'OAcover1'+pack('>QQ',n,len(spans)))
    for lo,size in spans:
        h.update(pack('>QQ',lo,size))
        h.update(digest(lo,size))
    return h.digest()


def assemble(n, targets, raw_root, expected, bodies, fixed, words):
    """Cold verification. The caller must have authenticated targets, old root, and expected list digest."""
    plan=optimize(n,targets,fixed=fixed)
    require(len(words)==len(plan.words) and all(type(h) is bytes and len(h)==32 for h in words),
            'incorrect complement contour')
    require(len(bodies)==len(targets) and all(type(v) is bytes for v in bodies),'incorrect returned raw count')
    known=dict(zip(plan.words,words,strict=True))
    known.update(((p,1),TreeHash.leaf(body)) for p,body in zip(targets,bodies,strict=True))
    for lo,size in reversed(plan.joins):
        left=split_size(size)
        known[lo,size]=TreeHash.join(known[lo,left],known[lo+left,size-left])
    if (0,n) in known:
        require(known[0,n]==raw_root,'different original raw root')
    elif n:
        known[0,n]=raw_root
    else:
        require(raw_root==TreeHash.empty,'invalid empty source')
    require(anchor_digest(n,plan.anchors,lambda i,m:known[i,m])==expected,
            'different certified original operands')
    return tuple(zip(targets,bodies,strict=True))
