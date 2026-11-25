"""Native backward radix rows. Cell targets are hashes of genuine earlier complete rows."""

from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256
from struct import pack

from packed_digit_runs import require


ZERO=sha256(b"RdNil001").digest()
POST_EMPTY=sha256(b"").digest()
LIMIT=1<<64


def natural(x):
    return type(x) is int and 0<=x<LIMIT


def word(x):
    return type(x) is bytes and len(x)==32


def literal(x):
    if x is None:
        return b"\xff"*4
    require(type(x) is bytes and len(x)<0xffffffff,"invalid radix literal")
    return pack(">I",len(x))+x


def body_hash(name,successor,count,post):
    require(natural(count) and word(post),"invalid radix posting")
    return sha256(b"RdPay001"+literal(name)+literal(successor)+pack(">Q",count)+post).digest()


def join(prefix,left,right):
    return sha256(prefix+left+right).digest()


@lru_cache(maxsize=512)
def levels(bits,profile):
    require(natural(bits) and 1<=bits<=64 and type(profile) is int and 1<=profile<=64,"invalid radix profile")
    groups=[]
    z=0
    while z<bits:
        width=((z+1).bit_length()+profile-1)//profile
        groups.append((z,width))
        z+=width
    return tuple(groups)


def digit_layout(slots,profile):
    require(natural(slots) and slots>=1,"invalid allocated slot count")
    return levels(max(1,(slots-1).bit_length()),profile)


def digit(slot,z,width):
    return (slot>>z)&((1<<width)-1)


def divergence(layout,target,source):
    bit=(target^source).bit_length()-1
    for j,(z,b) in enumerate(layout):
        if z<=bit<z+b:
            return j
    raise ValueError("digit does not exist in this row")


def split_at(offset,n,domain):
    # Fixed bottom band, then doubling bands. On at most sixteen columns this is exactly RFC splitting.
    if domain==b"RdCol001" and (offset==0 or offset>=8 and offset&(offset-1)==0):
        band=max(8,offset)
        if n>band:return band
    return 1<<((n-1).bit_length()-1)


def vector_root(values,domain,offset=0):
    require(len(values)>0,"empty radix vector")
    def walk(start,n):
        if n==1:return values[start]
        cut=split_at(offset+start,n,domain)
        return join(domain,walk(start,cut),walk(start+cut,n-cut))
    return walk(0,len(values))


def vector_path(values,index,domain,offset=0):
    require(0<=index<len(values),"radix opening outside vector")
    if len(values)==1:return []
    cut=split_at(offset,len(values),domain)
    if index<cut:
        return vector_path(values[:cut],index,domain,offset)+[vector_root(values[cut:],domain,offset+cut)]
    return vector_path(values[cut:],index-cut,domain,offset+cut)+[vector_root(values[:cut],domain,offset)]


def recover(value,index,n,siblings,domain):
    require(0<=index<n and isinstance(siblings,(list,tuple)),"invalid radix branch")
    right=[]
    offset=0
    while n>1:
        cut=split_at(offset,n,domain)
        right.append(index>=cut)
        if index<cut:n=cut
        else:
            index,n=index-cut,n-cut
            offset+=cut
    require(len(right)==len(siblings) and all(word(s) for s in siblings),"wrong radix branch encoding")
    for side,s in zip(reversed(right),siblings):
        value=join(domain,s,value) if side else join(domain,value,s)
    return value


@dataclass(frozen=True,slots=True)
class Row:
    seq:int
    slot:int
    slots:int
    body:bytes
    root:bytes
    columns:bytes|None=None

    def meta(self):
        return [self.seq,self.slot,self.slots,self.body]


def row_hash(seq,slot,slots,body,columns):
    return sha256(b"RdRow001"+pack(">QQQ",seq,slot,slots)+body+columns).digest()


@lru_cache(maxsize=65)
def empty_table(height):
    if height==0:return ZERO
    child=empty_table(height-1)
    return join(b"RdTab001",child,child)


class Table:
    def __init__(self,bits):
        self.width=1<<bits
        self.tree={}
        self.ids={}

    def siblings(self,branch):
        i=self.width+branch
        path=[]
        while i>1:
            path.append(self.tree.get(i^1,empty_table(len(path))))
            i//=2
        return path

    def subroot(self,start,size):
        require(size>0 and size&(size-1)==0 and start%size==0 and 0<=start<=self.width-size,
                "invalid digit subtree")
        return self.tree.get((self.width+start)//size,empty_table(size.bit_length()-1))

    def masked(self,branch):
        return recover(ZERO,branch,self.width,self.siblings(branch),b"RdTab001")

    def put(self,branch,seq,value):
        self.ids[branch]=seq
        i=self.width+branch
        self.tree[i]=value
        height=0
        while i>1:
            i//=2
            empty=empty_table(height)
            self.tree[i]=join(b"RdTab001",self.tree.get(2*i,empty),self.tree.get(2*i+1,empty))
            height+=1


class Writer:
    def __init__(self,profile=1):
        digit_layout(1,profile)
        self.profile=profile
        self.tables={}
        self.last=None

    def append(self,slot,body,*,capture=False):
        n=self.last.seq if self.last else 0
        slots=self.last.slots if self.last else 0
        require(n+1<LIMIT and natural(slot) and slot<=slots and word(body),"noncausal radix assignment")
        old_layout=digit_layout(slots,self.profile) if slots else ()
        slots=max(slots,slot+1)
        layout=digit_layout(slots,self.profile)
        sections=[]
        changes=[]
        ids=[] if capture else None
        for j,(z,b) in enumerate(layout):
            parent=slot>>(z+b)
            key=z,parent
            if key not in self.tables:
                self.tables[key]=Table(b)
                if j>=len(old_layout) and self.last and parent==0:
                    self.tables[key].put(0,n,self.last.root)
            table=self.tables[key]
            a=digit(slot,z,b)
            sections.append(table.masked(a))
            changes.append((table,a))
            if capture:
                entries=[table.ids.get(child,0) for child in range(table.width)]
                entries[a]=0
                ids.append(entries)
        columns=vector_root(sections,b"RdCol001")
        root=row_hash(n+1,slot,slots,body,columns)
        self.last=Row(n+1,slot,slots,body,root,columns)
        for table,a in changes:table.put(a,n+1,root)
        return self.last,ids


def fields(row,bank,profile,identities):
    """Materialize the masked current-row tables from private integer addresses."""
    layout=digit_layout(row.slots,profile)
    require(len(identities)==len(layout),"incomplete private radix row")
    values=[]
    for ids,(z,b) in zip(identities,layout,strict=True):
        require(len(ids)==1<<b and ids[digit(row.slot,z,b)]==0 and all(0<=i<row.seq for i in ids),
                "invalid private radix coordinates")
        values.append([bank[i-1].root if i else ZERO for i in ids])
    return values,[vector_root(v,b"RdTab001") for v in values]


def prove(bank,seq,target,profile,lookup):
    """lookup returns all masked cell addresses for this row; no earlier row preimages are needed."""
    require(natural(seq) and 0<seq<=len(bank) and natural(target),"unknown radix request")
    result=[]
    while seq:
        row=bank[seq-1]
        if (row.slot==target or target>=row.slots) and row.columns is not None:
            result.append(row.meta()+[row.columns])
            break
        ids=lookup(row)
        values,columns=fields(row,bank,profile,ids)
        if row.slot==target or target>=row.slots:
            result.append(row.meta()+[vector_root(columns,b"RdCol001")])
            break
        shape=digit_layout(row.slots,profile)
        j=divergence(shape,target,row.slot)
        child=digit(target,*shape[j])
        result.append(row.meta()+[vector_path(columns,j,b"RdCol001"),vector_path(values[j],child,b"RdTab001")])
        seq=ids[j][child]
    return result


def read(seq,root,target,profile,proof):
    """Return the authenticated state-body reference, or None for an unoccupied numeric slot."""
    require(natural(seq) and seq>0 and word(root) and natural(target) and isinstance(proof,(list,tuple))
            and 1<=len(proof)<=65,"bad radix search statement")
    previous=None
    frames=[]
    found=None
    for idx,item in enumerate(proof):
        require(isinstance(item,(list,tuple)) and len(item) in (5,6),"malformed radix hop")
        i,y,slots,body=item[:4]
        require(natural(i) and 1<=i<=seq and natural(y) and natural(slots) and y<slots<=i and word(body),
                "invalid radix header")
        if previous is None:
            require(i==seq,"wrong historical start row")
        else:
            old,capacity,height=previous
            require(i<old and slots<=capacity and (y>>height)==(target>>height),"invalid historical descent")
        last=idx+1==len(proof)
        if y==target or target>=slots:
            require(last and len(item)==5 and word(item[4]),"invalid radix stop")
            found=body if y==target else None
            frames.append((i,y,slots,body,item[4],None))
        else:
            require(len(item)==6,"missing certified radix exit")
            shape=digit_layout(slots,profile)
            j=divergence(shape,target,y)
            z,b=shape[j]
            previous=i,slots,z
            frames.append((i,y,slots,body,(j,len(shape),digit(target,z,b),1<<b),(item[4],item[5])))
    current=ZERO
    for i,y,slots,body,val,path in reversed(frames):
        if path is None:
            columns=val
        else:
            j,arity,child,fanout=val
            cp,ep=path
            cell=recover(current,child,fanout,ep,b"RdTab001")
            columns=recover(cell,j,arity,cp,b"RdCol001")
        current=row_hash(i,y,slots,body,columns)
    require(current==root,"radix search did not reach the authenticated historical root")
    return found
