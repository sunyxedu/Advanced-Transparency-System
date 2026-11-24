"""Stateless simultaneous inserts/replacements under the original VIndex v1 Torchwood Patricia hash."""

from dataclasses import dataclass
from bisect import bisect_left
from heapq import merge
from io import BytesIO

from ct_semantic_index import varint
from native_reorder_tape import natural,take
from packed_digit_runs import require
from vindex_external_audit import Cursor,EMPTY,VALUE,bit,mpt_join,mpt_leaf,split,valid_name


OPAQUE=0
FORK=1
GUARD=2
PRESENT=3
MAGIC=b'VIcut001'
FULL=b'VIall001'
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
    require(type(proof) is bytes,'invalid original map witness')
    if proof.startswith(FULL):
        unchanged=[]
        source=BytesIO(proof[len(FULL):])
        last=b''
        while source.tell()<len(proof)-len(FULL):
            length=natural(source)
            require(1<=length<=1024,'invalid disclosed native key length')
            key,value=take(source,length),take(source,32)
            require(valid_name(key) and last<key and key not in updates,'incorrect explicitly disclosed native leaf')
            unchanged.append(_leaf_unit(key,mpt_leaf(key,value)))
            last=key
        affected=(_leaf_unit(k,mpt_leaf(k,updates[k][0])) for k in sorted(updates) if updates[k][0] is not None)
        require(_fold(merge(unchanged,affected,key=lambda u:u[0]))==old_map_root,'different whole old VIndex map')
    else:
        unchanged=_old_units(old_map_root,updates,proof)
    fresh=(_leaf_unit(k,mpt_leaf(k,updates[k][1])) for k in sorted(updates))
    return _fold(merge(unchanged,fresh,key=lambda u:u[0]))


@dataclass(slots=True)
class DiskView:
    """Expose only old archived native nodes to the cut generator."""
    archive:object
    root:int

    def hash(self,idx):
        return Cursor(self.archive.tape,idx).v[-1]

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
        if not keys:
            out.extend(bytes([OPAQUE])+(view.hash(idx) if hasattr(view,'hash') else view.node(idx)[0]))
            continue
        _,b,a,z=view.node(idx)
        if b is not None:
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


def prove(archive,old_epoch,changes,*,strategy='blind',memo=None):
    idx,_=archive.root(old_epoch)
    view=DiskView(archive,idx)
    if strategy=='blind':
        return cut(view,changes)
    require(strategy in ('prefix','whole','shorter'),'unknown VIndex map witness')
    prepared=Prepared(view,memo)
    if strategy=='prefix':
        return prepared.prove(changes)
    if strategy=='whole':
        return prepared.whole(changes)
    changes=tuple(changes)
    return min((prepared.prove(changes),prepared.whole(changes)),key=len)


def from_lookups(root,changes,proofs):
    """Assemble a complete authenticated transition cut from ordinary stock same-snapshot point proofs."""
    require(_digest(root),'invalid old original map root')
    updates=_changes(changes)
    nodes={}
    for key,p in zip(sorted(updates),proofs,strict=True):
        require(type(p) is bytes,'invalid original lookup proof')
        value=updates[key][0]
        if root==EMPTY:
            require(value is None and not p,'incorrect old empty proof')
            continue
        source=BytesIO(p)
        found=key
        if value is None:
            size=natural(source)
            require(1<=size<=1024,'invalid old lookup guard')
            found=take(source,size)
            require(valid_name(found) and found!=key and natural(source)==32,'incorrect old absence guard')
            value=take(source,32)
        h=mpt_leaf(found,value)
        leaf=(None,found,value)
        require(nodes.setdefault(h,leaf)==leaf,'incompatible old leaf openings')
        prev=MAX_BIT+1
        while source.tell()<len(p):
            b=natural(source)
            sibling=take(source,32)
            require(b<prev and bit(found,b)==bit(key,b),'invalid original old lookup direction')
            a,z=(sibling,h) if bit(key,b) else (h,sibling)
            fork=(b,a,z)
            h=mpt_join(b,a,z)
            require(nodes.setdefault(h,fork)==fork,'incompatible old native branch openings')
            prev=b
        require(h==root,'different old root in original lookup batch')
    if not updates or root==EMPTY:
        return b''
    out=bytearray(MAGIC)
    seen=set()
    todo=[root]
    while todo:
        h=todo.pop()
        if h not in nodes:
            out.extend(bytes([OPAQUE])+h)
            continue
        require(h not in seen,'repeated element in original native tree')
        seen.add(h)
        b,a,z=nodes[h]
        if b is not None:
            out.extend(bytes([FORK])+varint(b))
            todo.extend((z,a))
        elif a in updates:
            require(z==updates[a][0],'incorrect previously covered value root')
            out.append(PRESENT)
        else:
            out.extend(bytes([GUARD])+varint(len(a))+a+z)
    return bytes(out)


def point_apply(root,key,old,new,proof):
    """Derive a genuine next root using one unchanged upstream lookup proof at the rolling old root."""
    require(_digest(root) and valid_name(key) and _digest(new) and (old is None or _digest(old)) and
            type(proof) is bytes,'invalid old native point transition')
    fresh=mpt_leaf(key,new)
    if root==EMPTY:
        require(old is None and not proof,'nonempty point proof against empty map')
        return fresh
    source=BytesIO(proof)
    other=key
    graft=None
    if old is None:
        length=natural(source)
        require(1<=length<=1024,'invalid earlier native guard length')
        other=take(source,length)
        require(valid_name(other) and other!=key and natural(source)==32,'incorrect previous native absence')
        old=take(source,32)
        graft=split(key,other)
    before=mpt_leaf(other,old)
    after=before if graft is not None else fresh
    prev=MAX_BIT+1
    def join_insert(cur,b):
        return mpt_join(b,cur,fresh) if bit(key,b) else mpt_join(b,fresh,cur)
    while source.tell()<len(proof):
        b=natural(source)
        sibling=take(source,32)
        require(b<prev and bit(other,b)==bit(key,b),'incorrect original native point path')
        if graft is not None and b<graft:
            after=join_insert(after,graft)
            graft=None
        if bit(key,b):
            before=mpt_join(b,sibling,before)
            after=mpt_join(b,sibling,after)
        else:
            before=mpt_join(b,before,sibling)
            after=mpt_join(b,after,sibling)
        prev=b
    require(before==root,'unbound original map point')
    return join_insert(after,graft) if graft is not None else after


def _range(rep,b):
    if b==0:
        return b'',None
    length=(b+7)//8
    clear=(-b)%8
    raw=(rep+b'\0')[:length]
    require(len(raw)==length,'native node lacks an in-range representative')
    lower=(int.from_bytes(raw,'big')>>clear)<<clear
    upper=lower+(1<<clear)
    return lower.to_bytes(length,'big'),upper.to_bytes(length,'big') if upper.bit_length()<=8*length else None


class Prepared:
    """Provider-only minimum single-guard costs. Build once per retained subtree identity."""
    def __init__(self,view,memo=None):
        self.view=view
        self.root=view.root
        self.memo={} if memo is None else memo
        todo=[(view.root,False)] if view.root else []
        while todo:
            idx,finish=todo.pop()
            if idx in self.memo:
                continue
            value=view.node(idx) if finish is False else finish
            h,b,a,z=value
            if b is None:
                self.memo[idx]=(value,a,1+len(varint(len(a)))+len(a)+32,False)
            elif finish is False:
                todo.extend(((idx,value),(z,False),(a,False)))
            else:
                _,la,lc,_=self.memo[a]
                _,ra,rc,_=self.memo[z]
                side=rc<lc
                self.memo[idx]=(value,ra if side else la,1+len(varint(b))+33+min(lc,rc),side)

    def node(self,idx):
        return self.memo[idx][0]

    def hash(self,idx):
        return self.node(idx)[0]

    def prove(self,changes):
        updates=_changes(changes)
        if not updates or not self.root:
            return b''
        ordered=sorted(k+b'\0' for k in updates)
        out=bytearray(MAGIC)
        todo=[(self.root,0,len(ordered),False)]
        while todo:
            idx,start,stop,need_anchor=todo.pop()
            (h,b,a,z),rep,_,side=self.memo[idx]
            if start==stop and not need_anchor:
                out.extend(bytes([OPAQUE])+h)
            elif b is None:
                if a in updates:
                    require(z==updates[a][0],'incorrect earlier source value')
                    out.append(PRESENT)
                else:
                    out.extend(bytes([GUARD])+varint(len(a))+a+z)
            else:
                out.extend(bytes([FORK])+varint(b))
                lo,hi=_range(rep,b)
                start=bisect_left(ordered,lo,start,stop)
                stop=bisect_left(ordered,hi,start,stop) if hi is not None else stop
                mid=bisect_left(ordered,_prefix_unit(rep,b,1,h)[0],start,stop)
                anchor=start==stop
                todo.extend(((z,mid,stop,anchor and side),(a,start,mid,anchor and not side)))
        return bytes(out)

    def whole(self,changes):
        """Strong stateless full-old-map control: prior touched (key,value) inputs are already paid."""
        updates=_changes(changes)
        if not updates or not self.root:
            return b''
        out=bytearray(FULL)
        todo=[self.root]
        while todo:
            _,b,a,z=self.node(todo.pop())
            if b is not None:
                todo.extend((z,a))
            elif a not in updates:
                out.extend(varint(len(a))+a+z)
        return bytes(out)
