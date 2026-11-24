"""Stateless simultaneous inserts/replacements under the original VIndex v1 Torchwood Patricia hash."""

from dataclasses import dataclass
from heapq import merge
from io import BytesIO

from ct_semantic_index import varint
from native_reorder_tape import natural,take
from packed_digit_runs import require
from vindex_external_audit import Cursor,EMPTY,VALUE,bit,mpt_join,mpt_leaf,valid_name


OPAQUE=0
FORK=1
GUARD=2
PRESENT=3
MAGIC=b'VIcut001'
MAX_BIT=8191


def _digest(v):
    return type(v) is bytes and len(v)==32


def _changes(entries):
    updates={}
    for key,old,new in entries:
        require(valid_name(key) and (old is None or _digest(old)) and _digest(new) and key not in updates,
                'invalid or duplicate VIndex map update')
        updates[key]=(old,new)
    return updates


def _leaf_unit(key,h):
    # Printable original keys contain no NUL. One terminator suffices to
    # distinguish all actual VIndex v1 leaves, also for prefix-related names.
    return key+b'\0',8*(len(key)+1),h


def _prefix_unit(rep,b,side,h):
    j,n=divmod(b,8)
    require(j<=len(rep),'native fork beyond the exposed representative')
    x=rep[j] if j<len(rep) else 0
    mask=1<<(7-n)
    prefix=rep[:j]+bytes([(x&~(2*mask-1))|(side*mask)])
    return prefix,b+1,h


def _separate(a,b):
    """The first differing significant bit. An overlap would conceal a touched key."""
    s,bits,_=a
    t,nbits,_=b
    limit=min(bits,nbits)
    for i in range((limit+7)//8):
        diff=s[i]^t[i]
        if diff:
            p=8*i+8-diff.bit_length()
            if p<limit:
                require(s[i]<t[i],'unordered original Patricia frontier')
                return p
            break
    raise ValueError('a changed key or old cell intersects a hidden original prefix')


def _fold(units):
    roots=[]
    bits=[]
    previous=None
    def reduce():
        right=roots.pop()
        roots[-1]=mpt_join(bits.pop(),roots[-1],right)
    for unit in units:
        if previous is not None:
            p=_separate(previous,unit)
            while bits and bits[-1]>p:
                reduce()
            require(not bits or bits[-1]<p,'noncanonical original Patricia split')
            bits.append(p)
        roots.append(unit[2])
        previous=unit
    while bits:
        reduce()
    return roots[0] if roots else EMPTY


def _old_units(root,updates,proof):
    require(type(proof) is bytes,'invalid original map witness')
    if root==EMPTY:
        require(not proof and all(old is None for old,_ in updates.values()),'old empty map has a claimed old value')
        return []
    source=BytesIO(proof)
    require(take(source,len(MAGIC))==MAGIC,'wrong original Patricia transition')
    # Full old leaves in a native inorder walk appear in canonical byte-name order.
    present=iter(sorted(k for k,(old,_) in updates.items() if old is not None))
    units=[]
    labels=[]
    old=[]
    stack=[(-1,False)]
    while stack:
        parent,closing=stack.pop()
        if closing:
            right,r,ri=old.pop()
            left,l,li=old.pop()
            require(l is not None or r is not None,'original opaque branch lacks an authenticated representative')
            if l is not None:
                require(bit(l,parent)==0,'old left child routes right')
            if r is not None:
                require(bit(r,parent)==1,'old right child routes left')
            if l is None:
                units[li]=_prefix_unit(r,parent,0,left)
            if r is None:
                units[ri]=_prefix_unit(l,parent,1,right)
            old.append((mpt_join(parent,left,right),l if l is not None else r,None))
            continue
        op=take(source,1)[0]
        if op==FORK:
            b=natural(source)
            require(parent<b<=MAX_BIT,'out-of-order or oversized VIndex fork bit')
            stack.extend(((b,True),(b,False),(b,False)))
        elif op==OPAQUE:
            idx=len(units)
            units.append(None)
            labels.append(False)
            old.append((take(source,32),None,idx))
        elif op in (PRESENT,GUARD):
            if op==PRESENT:
                key=next(present,None)
                require(key is not None,'unexpected original updated leaf')
                value=updates[key][0]
            else:
                length=natural(source)
                require(1<=length<=1024,'oversized old native key')
                key=take(source,length)
                value=take(source,32)
                require(valid_name(key) and key not in updates,'unclassified old touched key')
            h=mpt_leaf(key,value)
            units.append(_leaf_unit(key,h))
            labels.append(op==PRESENT)
            old.append((h,key,None))
        else:
            raise ValueError('invalid native Patricia cut opcode')
    require(not source.read(1) and len(old)==1 and old[0][0]==root and old[0][1] is not None
            and next(present,None) is None,'incorrect previous VIndex map or incomplete touched old values')
    # Root equality authenticates the genuine old topology. Explicit disjointness
    # here also prevents a claim of absence under an untouched hidden prefix.
    return [unit for unit,replaced in zip(units,labels,strict=True) if not replaced]


def apply(old_map_root,changes,proof):
    """Bind every claimed prior value/absence and compute the sole permitted new native map root."""
    require(_digest(old_map_root),'invalid original map root')
    updates=_changes(changes)
    if not updates:
        require(proof==b'' and type(proof) is bytes,'unexpected no-op witness')
        return old_map_root
    unchanged=_old_units(old_map_root,updates,proof)
    fresh=(_leaf_unit(k,mpt_leaf(k,updates[k][1])) for k in sorted(updates))
    return _fold(merge(unchanged,fresh,key=lambda u:u[0]))


@dataclass(slots=True)
class DiskView:
    """Expose only old archived native nodes to the cut generator."""
    archive:object
    root:int

    def node(self,idx):
        row=Cursor(self.archive.tape,idx).v
        _,_,code,a,b,h=row
        if code:
            return h,code-1,a,b
        size=int.from_bytes(self.archive._take('keys',a,2),'big')
        key=self.archive._take('keys',a+2,size)
        value=VALUE.unpack(self.archive._take('values',b,VALUE.size))[-1]
        return h,None,key,value


def cut(view,changes):
    updates=_changes(changes)
    if not updates or not view.root:
        return b''
    out=bytearray(MAGIC)
    todo=[(view.root,list(updates))]
    while todo:
        idx,keys=todo.pop()
        h,b,a,z=view.node(idx)
        if not keys:
            out.extend(bytes([OPAQUE])+h)
        elif b is not None:
            left=[]
            right=[]
            for key in keys:
                (right if bit(key,b) else left).append(key)
            out.extend(bytes([FORK])+varint(b))
            todo.extend(((z,right),(a,left)))
        elif a in updates:
            require(z==updates[a][0],'publisher has a different old value')
            out.append(PRESENT)
        else:
            out.extend(bytes([GUARD])+varint(len(a))+a+z)
    return bytes(out)


def prove(archive,old_epoch,changes):
    idx,_=archive.root(old_epoch)
    return cut(DiskView(archive,idx),changes)
