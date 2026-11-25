"""Preserve every original RdRow001 while sharing sorted runs of masked child tables."""

from collections import Counter

from backward_radix_batch_transition import FixedMask, Frontier, prove_frontier
from backward_radix_rows import (LIMIT, Row, Table, ZERO, digit, digit_layout, natural, row_hash,
                                 split_at, word, join)
from backward_radix_transition import COL, Node
from batch_spine_history import normalize
from packed_digit_runs import require


def column_tree(values,size,work,old=None,limit=None):
    stop=size if limit is None else limit
    def build(at,n,previous):
        if at>=stop:
            require(previous is not None,"missing unchanged historical column subtree")
            return previous
        if n==1:return Node(values[at])
        k=split_at(at,n,COL)
        left=build(at,k,previous.left if previous else None)
        right=build(at+k,n-k,previous.right if previous else None)
        work["directory"]+=1
        return Node(join(COL,left.value,right.value),left,right)
    return build(0,size,old)


def clipped(node,size,limit):
    """Persistent pruning; shared old/new directory suffixes must remain intact."""
    def take(n,at,width):
        if at>=limit:return Node(n.value)
        if at+width<=limit:return n
        k=split_at(at,width,COL)
        return Node(n.value,take(n.left,at,k),take(n.right,at+k,width-k))
    return take(node,0,size)


def sweep(tables,seq,slots,root,entries,profile,emit=None):
    """Apply sorted distinct writes to either live actual tables or an authenticated sparse cut."""
    require(seq+len(entries)<LIMIT,"exhausted original row number")
    if not entries:
        return (seq,slots,root),{}
    final=max(slots,entries[-1][0]+1)
    final_shape=digit_layout(final,profile)
    of_bit=[j for j,(_,b) in enumerate(final_shape) for _ in range(b)]
    old_len=len(digit_layout(slots,profile)) if slots else 0
    work=Counter();pending=[];sections=[None]*len(final_shape);tree=None;previous=None

    def install(table,child,b,i,value):
        table.put(child,i,value)
        work["table"]+=0 if isinstance(table,FixedMask) else b
        work["run_writes"]+=1

    def close(low):
        for j in range(min(low,len(pending))):
            table,child=pending[j]
            install(table,child,final_shape[j][1],seq,root)

    for at,(slot,body) in enumerate(entries):
        slots=max(slots,slot+1);size=len(digit_layout(slots,profile))
        changed=size if previous is None or size!=old_len else of_bit[(previous^slot).bit_length()-1]+1
        close(changed)
        for j in range(changed):
            z,b=final_shape[j];key=z,slot>>(z+b)
            table=tables.get(key)
            if table is None:
                tables[key]=table=Table(b)
            if j>=old_len and seq and not key[1]:
                # Earlier rows did not hash this level. Its old zero representative
                # is exactly the preceding global row, even if many writes happened
                # in the virtual zero child earlier in this same release.
                install(table,0,b,seq,root)
            child=digit(slot,z,b)
            sections[j]=table.masked(child)
            work["table"]+=0 if isinstance(table,FixedMask) else b
            work["run_masks"]+=1
            if j==len(pending):pending.append((table,child))
            else:pending[j]=(table,child)
        if tree is None or size!=old_len:
            tree=column_tree(sections,size,work)
        else:
            tree=column_tree(sections,size,work,tree,changed)
        seq+=1
        root=row_hash(seq,slot,slots,body,tree.value)
        work["row"]+=1
        if emit is not None:
            last=size if at+1==len(entries) else min(size,of_bit[(slot^entries[at+1][0]).bit_length()-1])
            emit(Row(seq,slot,slots,body,root,tree.value),tree,size,last)
        previous=slot;old_len=size
    close(len(pending))
    return (seq,slots,root),dict(work)


class SweepWriter:
    """Compatible with the existing live Frontier prover for the next issued frame."""
    def __init__(self,profile=1,sentinel=None):
        self.profile=profile
        self.tables={};self.owners={};self.active={};self.bank=[];self.last=None
        if sentinel is not None:self.publish([(0,sentinel)])

    def publish(self,changes):
        old=self.last
        seq,slots,root=(old.seq,old.slots,old.root) if old else (0,0,ZERO)
        entries,final=normalize(changes,slots)
        if not entries:return old,{}
        shape=digit_layout(final,self.profile)
        retire={}
        def emit(row,tree,size,owns):
            self.bank.append(row)
            for j in range(owns):
                z,b=shape[j];key=z,row.slot>>(z+b)
                prior=self.owners.get(key)
                if prior is not None:retire[prior]=min(retire.get(prior,j),j)
                self.owners[key]=row.seq
            if owns:self.active[row.seq]=(clipped(tree,size,owns),size)
        _,work=sweep(self.tables,seq,slots,root,entries,self.profile,emit)
        for before,limit in retire.items():
            if limit:
                tree,size=self.active[before]
                self.active[before]=clipped(tree,size,limit),size
            else:
                del self.active[before]
        self.last=self.bank[-1]
        return self.last,work

    def proof(self,changes):
        """changes maps each slot to (authenticated old body or None, new body)."""
        require(self.last is not None,"expected an initialized original head")
        return prove_frontier(self,changes)


def verify_sweep(seq,slots,root,changes,profile,packet,*,return_rows=False):
    """Use the unchanged native old-frontier transcript, then rederive the whole sequential row chain."""
    require(natural(seq) and natural(slots) and 1<=slots<=seq and seq+len(changes)<LIMIT and word(root),
            "invalid old native publication")
    bridge=Frontier(profile,changes,slots,None,packet)
    bridge.open(seq,slots,root)
    values=[]
    capture=(lambda row,tree,size,owns:values.append(row)) if return_rows else None
    head,work=sweep(bridge.tables,seq,slots,root,[(s,v[1]) for s,v in changes.items()],profile,capture)
    return head,values,work
