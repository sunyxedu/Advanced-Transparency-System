"""Store only an unsealed fragment's root, its binary shape, and positions in the shared original log."""

from dataclasses import dataclass
from struct import pack

import blocked_postings as bp
import nested_postings as hist
from packed_digit_runs import require
import posting_page_tree as avl

Opening=bp.Opening
Merge=bp.Merge
open_range=bp.open_range
read_range=bp.read_range
last_position=bp.last_position


@dataclass(frozen=True,slots=True)
class Shape:
    position:int|None
    left:object=None
    right:object=None


def shape_data(root,count):
    require(root is not None and count>0,"unavailable original fragment")
    items=[]
    flags=bytearray((2*count+6)//8)
    cursor=0
    stack=[(root,False)]
    while stack:
        node,visited=stack.pop()
        if visited:
            flags[cursor//8]|=1<<(cursor%8)
        elif node.position is not None:
            items.append(node.position)
        else:
            stack.extend(((node,True),(node.right,False),(node.left,False)))
            continue
        cursor+=1
    require(cursor==2*count-1 and len(items)==count,"wrong stored fragment shape")
    return tuple(items),bytes(flags)


def flags(program,count):
    n=2*count-1
    require(count>0 and type(program) is bytes and len(program)==(n+7)//8 and
            (n%8==0 or program[-1]>>(n%8)==0),"bad fragment shape extent")
    return ((program[i//8]>>(i%8))&1 for i in range(n))


@dataclass(frozen=True,slots=True)
class Fragment:
    end:hist.Ref
    shape:Shape|None

    def positions(self): return shape_data(self.shape,self.end.count)[0]

    def evidence(self,rows):
        return (shape_data(self.shape,self.end.count)[1],rows)

    def disclosed(self,piece):
        require(type(piece) is tuple and len(piece)==2,"missing short fragment shape")
        return piece[1]

    def authenticate(self,rows,piece):
        result=reconstruct(piece[0],rows,False)
        require(result.end==self.end,"unbound short position fragment")


def single(pos,value,keep):
    return Fragment(hist.atom(pos,value),Shape(pos) if keep else None)


def attach(a,b,keep):
    if a is None: return b
    if b is None: return a
    return Fragment(hist.join(a.end,b.end),Shape(None,a.shape,b.shape) if keep else None)


def reconstruct(program,rows,keep):
    bp.check_rows(rows)
    stack=[];index=0
    for op in flags(program,len(rows)):
        if op:
            require(len(stack)>=2,"short fragment tree underflow")
            r=stack.pop()
            stack.append(attach(stack.pop(),r,keep))
        else:
            require(index<len(rows),"extra original position")
            stack.append(single(*rows[index],keep))
            index+=1
    require(index==len(rows) and len(stack)==1,"incomplete fragment tree")
    return stack[0]


@dataclass(frozen=True,slots=True)
class Descriptor:
    left:hist.Ref|None
    center:avl.Summary|None
    right:hist.Ref|None

    def opaque(self):
        return List(Fragment(self.left,None) if self.left else None,avl.Tree(self.center) if self.center else None,
                    Fragment(self.right,None) if self.right else None)

    def ref(self,cap):
        require(type(cap) is int and 2<=cap<1<<31 and (self.left is None or type(self.left) is hist.Ref)
                and (self.right is None or type(self.right) is hist.Ref)
                and (self.center is None or type(self.center) is avl.Summary),"invalid position-list fields")
        buf=bytearray(b"PBROPE01"+pack(">I",cap))
        parts=[]
        for item in (self.left,self.center,self.right):
            buf.append(int(item is not None))
            if item is not None:
                buf.extend(item.encode())
                if type(item) is avl.Summary: parts.append(item.ref)
                else:
                    require(item.count<cap,"overfull unsealed fragment")
                    parts.append(item)
        require(parts and all(a.last<b.first for a,b in zip(parts,parts[1:])),"overlapping normalized sections")
        n=sum(r.count for r in parts)
        require((self.center is not None and n>=cap) or
                (self.left is not None and self.center is None and self.right is None and n<cap),"wrong normalized list form")
        return hist.Ref(parts[0].first,parts[-1].last,n,bp.hash_(buf))


@dataclass(frozen=True,slots=True)
class List:
    left:Fragment|None
    center:avl.Tree|None
    right:Fragment|None

    @property
    def descriptor(self):
        return Descriptor(self.left.end if self.left else None,self.center.summary if self.center else None,
                          self.right.end if self.right else None)


def fragment(rows):
    result=None
    for i,v in rows:
        result=attach(result,single(i,v,True),True)
    return result


def build(cap,rows):
    bp.check_rows(rows)
    require(2<=cap<1<<31,"invalid page target")
    if len(rows)<cap: return List(fragment(rows),None,None)
    end=len(rows)//cap*cap
    pages=[bp.page(cap,rows[i:i+cap],True) for i in range(0,end,cap)]
    return List(None,avl.balanced(pages),fragment(rows[end:]))


def receive_source(cap,expected,rows):
    bp.check_rows(rows)
    peaks=[]
    for j,(i,v) in enumerate(rows): hist.carry(j,peaks,hist.atom(i,v),hist.join)
    require(hist.fold(peaks,hist.join)==expected,"incorrect canonical source occurrences")
    return build(cap,rows)


class Builder:
    def __init__(self,raw_hash=None,proof=None):
        self.raw_hash=raw_hash
        self.keeping=proof is None
        self.data=[] if self.keeping else iter(proof.fragments)
        self.avl=avl.Joins(None if self.keeping else proof.joins)

    def seal(self,cap,f):
        require(f is not None and 0<f.end.count<2*cap,"invalid sealed extent")
        if self.keeping:
            ps,shape=shape_data(f.shape,f.end.count)
            rows=tuple((p,self.raw_hash(p)) for p in ps)
            self.data.append((shape,rows))
        else:
            witness=next(self.data,None)
            require(type(witness) is tuple and len(witness)==2,"missing page formation evidence")
            shape,rows=witness
            require(type(rows) is tuple and len(rows)==f.end.count,"wrong number of original rows for a page")
        f.authenticate(rows,(shape,rows))
        return bp.page(cap,rows,self.keeping)

    def merge(self,cap,a,b):
        l,r=a.descriptor.ref(cap),b.descriptor.ref(cap)
        require(l.last<r.first,"overlapping chronological inputs")
        if a.center is None and b.center is None:
            f=attach(a.left,b.left,self.keeping)
            return List(f,None,None) if f.end.count<cap else List(None,self.seal(cap,f),None)
        if a.center is None:
            f=attach(a.left,b.left,self.keeping)
            if f.end.count<cap: return List(f,b.center,b.right)
            return List(None,self.avl.concat(self.seal(cap,f),b.center),b.right)
        if b.center is None:
            f=attach(a.right,b.left,self.keeping)
            if f.end.count<cap: return List(a.left,a.center,f)
            return List(a.left,self.avl.concat(a.center,self.seal(cap,f)),None)
        f=attach(a.right,b.left,self.keeping)
        middle=self.avl.concat(a.center,self.seal(cap,f)) if f else a.center
        return List(a.left,self.avl.concat(middle,b.center),b.right)


def combine(cap,a,b,raw_hash):
    writer=Builder(raw_hash)
    new=writer.merge(cap,a,b)
    return new,Merge((a.descriptor,b.descriptor),tuple(writer.data),writer.avl.finish())


def verify_merge(cap,l,r,proof):
    require(type(proof) is Merge and type(proof.before) is tuple and len(proof.before)==2
            and all(type(x) is Descriptor for x in proof.before)
            and type(proof.fragments) is tuple and type(proof.joins) is tuple,"invalid page merge")
    a,b=proof.before
    require(a.ref(cap)==l and b.ref(cap)==r,"wrong previous chronology")
    reader=Builder(proof=proof)
    new=reader.merge(cap,a.opaque(),b.opaque())
    reader.avl.finish()
    sentinel=object()
    require(next(reader.data,sentinel) is sentinel,"unused page formation")
    return new.descriptor.ref(cap)
