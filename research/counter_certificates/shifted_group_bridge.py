"""Exact shared-subtree bridge from an original local occurrence tree to a global peak-bracketed history."""

import banded_peak_log as native
from compact_manifest_projection import natural
from ct_semantic_index import varint
from monotone_graph import Reader
import nested_postings as hist
from packed_digit_runs import require
from vindex_history import uint


RFC=native.Layout()


def _subtree(node,a,w):
    while node is not None and node.start<=a and a+w<=node.start+node.size:
        if (node.start,node.size)==(a,w):
            return node
        if node.size==1:
            break
        left,right=node.children()
        if a+w<=right.start:
            node=left
        elif a>=right.start:
            node=right
        else:
            break
    return None


def _past_parts(before,target):
    if before is None:
        return ()
    # All native perfect blocks of the old prefix remain genuine subtrees.
    if before.left is None or _subtree(target,before.start,before.size)==before:
        return ((before.start,before.size),)
    return _past_parts(before.left,target)+_past_parts(before.right,target)


def _tail_size(node,limit):
    # Every nonperfect subtree of the local RFC tree ends at the new endpoint.
    # Starting at the youngest global peak, grow only while its sibling is one peak.
    path=[]
    while node.left is not None:
        path.append(node)
        node=node.right
    result=node.size
    for parent in reversed(path):
        if parent.size>limit or parent.left.left is not None:
            break
        result=parent.size
    require(result<=limit,"different terminal perfect peak")
    return result


def parts(before,count,old_layout=RFC,new_layout=RFC):
    """Return the coarsest simultaneous native subexpressions for the old tree and the certified incoming group."""
    require(uint(before) and type(count) is int and count>0 and uint(before+count),"invalid chronological group counts")
    new=new_layout.tree(before+count)
    old=_past_parts(old_layout.tree(before),new)
    if before:
        width=before&-before
        full,tail=divmod(count,width)
    else:
        width,full,tail=1,0,count
    incoming=[(before+i*width,width) for i in range(full)]
    if tail:
        stop=_tail_size(new,tail)
        at=before+count-tail
        remaining=tail
        while remaining>stop:
            w=1<<(remaining.bit_length()-1)
            incoming.append((at,w))
            at+=w
            remaining-=w
        require(remaining==stop,"terminal group does not match a canonical suffix")
        incoming.append((at,stop))
    return old,tuple(incoming)


def _eval(node,offset,opaque):
    span=node.start+offset,node.size
    if span in opaque:
        return opaque[span]
    require(node.size>1,"missing native group leaf")
    high,low=node.children()
    return hist.join(_eval(high,offset,opaque),_eval(low,offset,opaque))


def root(atoms,layout=RFC):
    """Independent direct construction for a producer with actual original (position, raw-leaf) atoms."""
    return _eval(layout.tree(len(atoms)),0,{(i,1):v for i,v in enumerate(atoms)}) if atoms else None


def _fields(outer,spans,send=None,reader=None,*,target=None,raw_hashes=None):
    if not spans:
        require(outer is None,"unsupported nonempty old per-key state")
        return {},b""
    outer.encode()
    require(sum(w for _,w in spans)==outer.count,"unbound group occurrence count")
    if len(spans)==1:
        return {spans[0]:outer},b""
    data=bytearray()
    known={}
    at=spans[0][0]
    prev=outer.first-1
    dense=outer.count==outer.last-outer.first+1
    for i,span in enumerate(spans):
        a,w=span
        row=None if send is None else send[span]
        last=i==len(spans)-1
        if dense:
            first=outer.first+a-at
            end=first+w-1
        else:
            if i==0:
                first=outer.first
            elif last and w==1:
                first=outer.last
            elif row is not None:
                first=row.first
                data.extend(varint(first-prev-1))
            else:
                first=prev+1+natural(reader)
            if w==1:
                end=first
            elif last:
                end=outer.last
            elif row is not None:
                end=row.last
                data.extend(varint(end-first-w+1))
            else:
                end=first+w-1+natural(reader)
        require(prev<first<=end<=outer.last and end-first+1>=w,"invalid chronological source positions")
        implicit=None
        if raw_hashes and end-first+1==w and w<=len(raw_hashes) and all(p in raw_hashes for p in range(first,end+1)):
            atoms={(a+j,1):hist.atom(first+j,raw_hashes[first+j]) for j in range(w)}
            implicit=_eval(_subtree(target,a,w),0,atoms)
        if row is None:
            row=implicit if implicit is not None else hist.Ref(first,end,w,reader.take(32))
        else:
            require((row.first,row.last,row.count)==(first,end,w),"different original subexpression metadata")
            if implicit is None:
                data.extend(row.root)
            else:
                require(implicit==row,"prepaid original leaves differ from the native occurrence group")
        known[span]=row
        prev=end
    require(prev==outer.last,"incomplete original endpoint")
    return known,bytes(data)


def prove(old_atoms,incoming,old_layout=RFC,new_layout=RFC,*,raw_hashes=None):
    past,count=len(old_atoms),len(incoming)
    left,right=parts(past,count,old_layout,new_layout)
    source=root(incoming)
    old=root(old_atoms,old_layout)
    body=tuple(old_atoms)+tuple(incoming)
    tree=new_layout.tree(len(body))
    available={(i,1):v for i,v in enumerate(body)}
    exposed={p:_eval(_subtree(tree,*p),0,available) for p in (*left,*right)}
    _,a=_fields(old,left,send=exposed,target=tree,raw_hashes=raw_hashes)
    _,b=_fields(source,right,send=exposed,target=tree,raw_hashes=raw_hashes)
    return old,source,root(body,new_layout),a+b


def verify(old,source,latest,proof,old_layout=RFC,new_layout=RFC,*,raw_hashes=None):
    """Both the older per-key descriptor and the original frame group must be independently authenticated."""
    require(type(source) is hist.Ref and type(latest) is hist.Ref and (old is None or type(old) is hist.Ref)
            and type(proof) is bytes,"invalid original group bridge")
    source.encode()
    if old is not None:
        old.encode()
        require(old.last<source.first,"nonchronological original source groups")
    before=0 if old is None else old.count
    if before:
        block=before&-before
        least=(source.count+block-1)//block
        available=len(raw_hashes) if raw_hashes is not None else 0
        require(least==1 or 32*(least-available)<=len(proof),"truncated shifted frontier")
    left,right=parts(before,source.count,old_layout,new_layout)
    r=Reader(proof)
    tree=new_layout.tree(before+source.count)
    a,_=_fields(old,left,reader=r,target=tree,raw_hashes=raw_hashes)
    b,_=_fields(source,right,reader=r,target=tree,raw_hashes=raw_hashes)
    r.done()
    if old is not None:
        require(_eval(old_layout.tree(before),0,a)==old,"different actual incoming old checkpoint")
    require(_eval(RFC.tree(source.count),before,b)==source,"different original local posting descriptor")
    require(_eval(tree,0,{**a,**b})==latest,"incorrect global occurrence history")
    return latest
