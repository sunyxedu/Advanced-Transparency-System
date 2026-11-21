"""Join nonoverlapping original histories as sealed position pages with two short live ends."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

import nested_postings as hist
from packed_digit_runs import require
import posting_page_tree as avl
from vindex_history import digest

L0=sha256(b"PBLEFT00").digest()
R0=sha256(b"PBRGHT00").digest()


def hash_(b): return sha256(b).digest()


def check_rows(rows):
    require(rows and all(type(i) is int and 0<=i<1<<64 and digest(v) for i,v in rows)
            and all(a[0]<b[0] for a,b in zip(rows,rows[1:])), "unordered original page contents")


def chain(prior,pos,value,left):
    return hash_((b"PBLEFT01" if left else b"PBRGHT01")+prior+pack(">Q",pos)+value)


@dataclass(frozen=True,slots=True)
class End:
    left_n:int
    right_n:int
    first:int
    last:int
    left:bytes
    right:bytes

    @property
    def count(self): return self.left_n+self.right_n

    def encode(self):
        require(0<=self.left_n<1<<32 and 0<=self.right_n<1<<32 and 0<=self.first<=self.last<1<<64 and
                0<self.count<=self.last-self.first+1 and digest(self.left) and digest(self.right) and
                (self.left_n or self.left==L0) and (self.right_n or self.right==R0),"invalid two-ended fragment")
        return pack(">IIQQ",self.left_n,self.right_n,self.first,self.last)+self.left+self.right


@dataclass(frozen=True,slots=True)
class Cell:
    position:int
    next:object


@dataclass(frozen=True,slots=True)
class Fragment:
    end:End
    left:Cell|None=None
    right:Cell|None=None

    def evidence(self,rows): return rows
    def disclosed(self,piece): return piece
    def authenticate(self,rows,piece): check_fragment(self.end,rows)

    def positions(self):
        def stack(cell):
            seq=[]
            while cell is not None:
                seq.append(cell.position)
                cell=cell.next
            return seq
        return stack(self.left)+list(reversed(stack(self.right)))


def push(part,items,left,retain):
    seq=reversed(items) if left else iter(items)
    e=part.end if part else None
    l,r=(part.left,part.right) if part else (None,None)
    for p,h in seq:
        require(digest(h) and type(p) is int and 0<=p<1<<64 and
                (e is None or (p<e.first if left else p>e.last)),"unordered fragment addition")
        n,m,hl,hr=(e.left_n,e.right_n,e.left,e.right) if e else (0,0,L0,R0)
        if left:
            e=End(n+1,m,p,e.last if e else p,chain(hl,p,h,True),hr)
            if retain: l=Cell(p,l)
        else:
            e=End(n,m+1,e.first if e else p,p,hl,chain(hr,p,h,False))
            if retain: r=Cell(p,r)
    return Fragment(e,l,r) if e else None


def check_fragment(end,rows):
    check_rows(rows)
    require(len(rows)==end.count,"wrong fragment length")
    f=push(None,rows[:end.left_n],True,False)
    f=push(f,rows[end.left_n:],False,False)
    require(f is not None and f.end==end,"unbound fragment contents")


def page(cap,rows,retain):
    check_rows(rows)
    require(1<=len(rows)<2*cap,"wrong sealed page length")
    buf=bytearray(b"PBSEAL01"+pack(">II",cap,len(rows)))
    for p,h in rows: buf.extend(pack(">Q",p)+h)
    ref=hist.Ref(rows[0][0],rows[-1][0],len(rows),hash_(buf))
    return avl.Tree(avl.Summary(1,1,ref),positions=tuple(p for p,_ in rows) if retain else None)


@dataclass(frozen=True,slots=True)
class Descriptor:
    left:End|None
    center:avl.Summary|None
    right:End|None

    def opaque(self): return List.opaque(self)

    def ref(self,cap):
        require(type(cap) is int and 2<=cap<1<<31,"invalid original page target")
        require((self.left is None or type(self.left) is End) and (self.right is None or type(self.right) is End)
                and (self.center is None or type(self.center) is avl.Summary),"invalid typed list fields")
        parts=[]
        body=bytearray(b"PBLIST01"+pack(">I",cap))
        for x in (self.left,self.center,self.right):
            body.append(int(x is not None))
            if x is not None:
                body.extend(x.encode())
                part=x.ref if type(x) is avl.Summary else x
                require(type(x) is avl.Summary or x.count<cap,"overfull end fragment")
                parts.append(part)
        require(parts and all(l.last<r.first for l,r in zip(parts,parts[1:])),"unordered list sections")
        total=sum(x.count for x in parts)
        require((self.center is not None and total>=cap) or
                (self.left is not None and self.center is None and self.right is None and total<cap),
                "invalid chronological list form")
        return hist.Ref(parts[0].first,parts[-1].last,total,hash_(body))


@dataclass(frozen=True,slots=True)
class List:
    left:Fragment|None
    center:avl.Tree|None
    right:Fragment|None

    @property
    def descriptor(self):
        return Descriptor(self.left.end if self.left else None,self.center.summary if self.center else None,
                          self.right.end if self.right else None)

    @classmethod
    def opaque(cls,d):
        return cls(Fragment(d.left) if d.left else None,avl.Tree(d.center) if d.center else None,
                   Fragment(d.right) if d.right else None)


def build(cap,rows):
    check_rows(rows)
    require(2<=cap<1<<31,"invalid page target")
    if len(rows)<cap: return List(push(None,rows,False,True),None,None)
    end=len(rows)//cap*cap
    pages=[page(cap,rows[i:i+cap],True) for i in range(0,end,cap)]
    return List(None,avl.balanced(pages),push(None,rows[end:],False,True))


@dataclass(frozen=True,slots=True)
class Merge:
    before:tuple
    fragments:tuple
    joins:tuple


class Builder:
    def __init__(self,raw_hash=None,fragments=(),joins=()):
        self.raw_hash=raw_hash
        self.data=[] if raw_hash is not None else iter(fragments)
        self.avl=avl.Joins(None if raw_hash is not None else joins)

    def expand(self,f):
        if f is None: return ()
        if self.raw_hash is None:
            rows=next(self.data,None)
            require(type(rows) is tuple,"missing opened fragment")
        else:
            rows=tuple((i,self.raw_hash(i)) for i in f.positions())
            self.data.append(rows)
        check_fragment(f.end,rows)
        return rows

    def merge(self,cap,a,b):
        retain=self.raw_hash is not None
        l,r=a.descriptor.ref(cap),b.descriptor.ref(cap)
        require(l.last<r.first,"overlapping original segments")
        if a.center is not None and b.center is not None:
            middle=self.expand(a.right)+self.expand(b.left)
            c=a.center
            if middle: c=self.avl.concat(c,page(cap,middle,retain))
            return List(a.left,self.avl.concat(c,b.center),b.right)
        prepend=a.center is None and (b.center is not None or l.count<r.count)
        small,big=(a,b) if prepend else (b,a)
        rows=self.expand(small.left)
        if big.center is None:
            end=push(big.left,rows,prepend,retain)
            if end.end.count<cap: return List(end,None,None)
            return List(None,page(cap,self.expand(end),retain),None)
        end=push(big.left if prepend else big.right,rows,prepend,retain)
        middle=big.center
        if end.end.count>=cap:
            sealed=page(cap,self.expand(end),retain)
            middle=self.avl.concat(sealed,middle) if prepend else self.avl.concat(middle,sealed)
            end=None
        return List(end,middle,big.right) if prepend else List(big.left,middle,end)


def combine(cap,a,b,raw_hash):
    writer=Builder(raw_hash)
    new=writer.merge(cap,a,b)
    return new,Merge((a.descriptor,b.descriptor),tuple(writer.data),writer.avl.finish())


def verify_merge(cap,old_left,old_right,w):
    require(type(w) is Merge and type(w.before) is tuple and len(w.before)==2 and type(w.fragments) is tuple
            and type(w.joins) is tuple,"invalid paged merge")
    l,r=w.before
    require(l.ref(cap)==old_left and r.ref(cap)==old_right,"wrong old list endpoints")
    reader=Builder(None,w.fragments,w.joins)
    result=reader.merge(cap,List.opaque(l),List.opaque(r))
    reader.avl.finish()
    stop=object()
    require(next(reader.data,stop) is stop,"unused fragment contents")
    return result.descriptor.ref(cap)


def overlap(ref,lo,hi):
    return lo<hi and ref.first<hi and lo<=ref.last


def last_position(value,lo,hi):
    for part in (value.right,value.center,value.left):
        if part is None: continue
        if not isinstance(part,avl.Tree):
            if not overlap(part.end,lo,hi): continue
            positions=part.positions()
        else:
            if not overlap(part.summary.ref,lo,hi): continue
            node=part
            while node.children:
                l,r=node.children
                node=r if r.summary.ref.first<hi else l
            positions=node.positions
        return next((i for i in reversed(positions) if lo<=i<hi),None)
    return None


@dataclass(frozen=True,slots=True)
class Opening:
    descriptor:Descriptor
    claimed:int|None
    forks:tuple
    pieces:tuple


def traverse(value,lo,hi,children,open_piece):
    def walk(n):
        if not overlap(n.summary.ref,lo,hi): return
        if n.summary.pages==1:
            open_piece(n)
        else:
            l,r=children(n)
            walk(l)
            walk(r)
    if value.left and overlap(value.left.end,lo,hi): open_piece(value.left)
    if value.center: walk(value.center)
    if value.right and overlap(value.right.end,lo,hi): open_piece(value.right)


def open_range(cap,value,lo,hi,latest,raw_hash,record):
    require(type(latest) is bool and 0<=lo<=hi<1<<64,"invalid original window")
    claimed=last_position(value,lo,hi) if latest else None
    start=lo if claimed is None else claimed
    writer=avl.Joins()
    pieces=[];payload=[]
    def piece(part):
        positions=part.positions if isinstance(part,avl.Tree) else part.positions()
        evidence=[]
        for i in positions:
            if start<=i<hi:
                payload.append(record(i))
                evidence.append((i,None))
            else:
                evidence.append((i,raw_hash(i)))
        pieces.append(tuple(evidence) if isinstance(part,avl.Tree) else part.evidence(tuple(evidence)))
    traverse(value,start,hi,writer.children,piece)
    return Opening(value.descriptor,claimed,writer.finish(),tuple(pieces)),tuple(payload)


def read_range(cap,root,lo,hi,latest,proof,payload):
    from ct_cold_disclosure import TreeHash
    require(type(latest) is bool and 0<=lo<=hi<1<<64 and type(proof) is Opening and type(payload) is tuple
            and proof.descriptor.ref(cap)==root,"wrong paged query endpoint")
    s=proof.claimed
    require(s is None or latest and type(s) is int and lo<=s<hi,"invalid latest position")
    first=lo if s is None else s
    reader=avl.Joins(proof.forks)
    parts,values=iter(proof.pieces),iter(payload)
    hits=[]
    def piece(part):
        item=next(parts,None)
        source=item if isinstance(part,avl.Tree) else part.disclosed(item)
        require(type(source) is tuple and 0<len(source)<2*cap,"invalid page opening length")
        rows=[]
        for i,other in source:
            require(type(i) is int and 0<=i<1<<64,"invalid original position")
            if first<=i<hi:
                v=next(values,None)
                require(other is None and type(v) is bytes,"missing original record")
                rows.append((i,TreeHash.leaf(v)))
                hits.append((i,v))
            else:
                require(digest(other),"missing boundary leaf")
                rows.append((i,other))
        if not isinstance(part,avl.Tree): part.authenticate(rows,item)
        else: require(page(cap,rows,False).summary==part.summary,"unbound sealed page")
    traverse(proof.descriptor.opaque(),first,hi,reader.children,piece)
    reader.finish()
    stop=object()
    require(next(parts,stop) is stop and next(values,stop) is stop,"unused range evidence")
    if latest:
        require((not hits if s is None else len(hits)==1 and hits[0][0]==s),"incomplete latest original answer")
    return tuple(hits)


def receive_source(cap,expected,rows):
    """The canonical per-key source tree is obtained by the same ordered RFC carries as CPSRC001."""
    check_rows(rows)
    peaks=[]
    for j,(i,v) in enumerate(rows):
        hist.carry(j,peaks,hist.atom(i,v),hist.join)
    require(hist.fold(peaks,hist.join)==expected,"incorrect canonical source occurrences")
    return build(cap,rows)
