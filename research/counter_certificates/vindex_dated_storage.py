"""Bit-packed, random-access storage for exact original VIndex historical point proofs."""

import mmap
from pathlib import Path
from struct import pack,unpack
import os

from ct_semantic_index import varint
import external_prefix_caps as cbor
from packed_digit_runs import require
from vindex_external_audit import EMPTY,ExternalAudit,bit,mpt_leaf,valid_name


COMMON=b'VDmeta01'
DIRECT=b'VDptrs01'
RANK=b'VDrank01'
BLOCK=b'VDfor001'


def _packed(values,width=None):
    values=list(values)
    if width is None:
        width=max(values,default=0).bit_length()
    out=bytearray()
    acc=used=0
    for v in values:
        require(type(v) is int and 0<=v<(1<<width),'fixed-width VIndex address overflow')
        acc|=v<<used
        used+=width
        while used>=8:
            out.append(acc&255)
            acc>>=8
            used-=8
    if used:
        out.append(acc)
    return bytes(out),[len(values),width]


def _rank(values):
    n=len(values)
    counter=max(1,(n.bit_length()+7)//8)
    width=8*counter
    out=bytearray()
    seen=0
    for a in range(0,n,8*width):
        v=0
        for j,b in enumerate(values[a:a+8*width]):
            if b:
                v|=1<<j
        out.extend(seen.to_bytes(counter,'little'))
        out.extend(v.to_bytes(width,'little'))
        seen+=v.bit_count()
    return bytes(out),[n,counter,width]


def _flags(size,positions):
    flags=bytearray(size)
    for p in positions:
        flags[p]=1
    return flags


def _write(path,magic,config,sections):
    offsets={}
    with Path(path).open('wb') as f:
        f.write(magic)
        for name,(data,meta) in sections.items():
            offsets[name]=[f.tell(),len(data),*meta]
            f.write(data)
        header=cbor.encode([config,offsets])
        f.write(header)
        f.write(pack('>I',len(header)))
    return {'header':len(magic)+len(header)+4,**{k:v[1] for k,v in offsets.items()}}


def write_common(plan,path,*,calendar=False,posting_values=True):
    """Shared native topology sites, old values, direct root addresses and original posting file locations."""
    j,g=plan.branch_rows,len(plan.counts)
    sections={
        'name_offsets':_packed(plan.key_offsets),
        'position_starts':_packed(plan.position_starts),
        'perfect_starts':_packed(plan.perfect_starts),
        'counts':_packed(plan.counts),
    }
    if posting_values:
        sections['nonperfect']=_rank(plan.nonperfect)
        sections['nonperfect_values']=(b''.join(plan.other_values),[])
    if not calendar:
        sections=dict(root_ids=_packed(plan.root_ids),branch_sites=_rank(_flags(j,plan.branch_starts)),
                      bits=_packed(plan.splits),leaf_sites=_rank(_flags(g,plan.leaf_starts)),**sections)
    return _write(path,COMMON,[plan.identity,j,g,plan.epochs],sections)


def direct(pairs):
    right=max((b for _,b in pairs),default=0).bit_length()
    values,meta=_packed((a<<right)|b for a,b in pairs)
    return values,[*meta,right]


def write_map(plan,path,mode,*,leaf_hashes=True,proper_hashes=True):
    if mode=='direct':
        magic=DIRECT
        routing=direct(plan.pairs)
    elif mode=='block':
        from vindex_pointer_blocks import encode
        magic=BLOCK
        routing=(min((encode(plan.pairs,len(plan.hashes),b) for b in (4,8,16,32,64,128)),key=len),[])
    else:
        require(mode in ('rank','rank-local'),'unsupported dated branch format')
        from rank_clock_archive import encode
        magic=RANK
        routing=(encode(plan.pairs,plan.site_of,plan.branch_starts,layout='local' if mode=='rank-local' else 'global'),[])
    require(proper_hashes or not leaf_hashes,'leaf-only hash section needs a different addressing scheme')
    count=len(plan.hashes) if leaf_hashes else plan.branch_rows if proper_hashes else 0
    return _write(path,magic,[plan.identity,leaf_hashes],{
        'digests':(b''.join(plan.hashes[:count]),[]),'children':routing})


class Source:
    def __init__(self,path,*,mapped=False,meter=True):
        self.file=Path(path).open('rb')
        self.size=os.fstat(self.file.fileno()).st_size
        self.meter=meter
        self.mapping=mmap.mmap(self.file.fileno(),0,access=mmap.ACCESS_READ) if mapped and self.size else None
        self.reset()

    def reset(self):
        self.calls=self.bytes=0
        self.pages=set()

    def take(self,at,n):
        require(0<=at<=self.size and 0<=n<=self.size-at,'historical archive read outside file')
        if not n:
            return b''
        if self.meter:
            self.calls+=1
            self.bytes+=n
            self.pages.update(range(at//4096,(at+n-1)//4096+1))
        data=self.mapping[at:at+n] if self.mapping is not None else os.pread(self.file.fileno(),n,at)
        require(len(data)==n,'truncated historical native file')
        return data

    def close(self):
        if self.mapping is not None:
            self.mapping.close()
        self.file.close()


class _Sections(Source):
    def __init__(self,path,permitted,**settings):
        super().__init__(path,**settings)
        self.magic=self.take(0,8)
        require(self.magic in permitted,'unknown native history file')
        n=unpack('>I',self.take(self.size-4,4))[0]
        require(n<=16384 and n<=self.size-12,'invalid native history header')
        self.config,self.tables=cbor.decode(self.take(self.size-4-n,n))
        limit=self.size-4-n
        require(all(8<=z[0]<=limit and 0<=z[1]<=limit-z[0] for z in self.tables.values()),'invalid native section geometry')

    def number(self,section,i):
        at,_,n,w,*_=self.tables[section]
        require(0<=i<n,'packed native index out of bounds')
        off,shift=divmod(i*w,8)
        return (int.from_bytes(self.take(at+off,(w+shift+7)//8),'little')>>shift)&((1<<w)-1)

    def rank(self,section,i):
        at,_,n,p,d=self.tables[section]
        require(0<=i<n,'native rank out of bounds')
        block,k=divmod(i,8*d)
        row=self.take(at+block*(p+d),p+d)
        return int.from_bytes(row[:p],'little')+(int.from_bytes(row[p:],'little')&((1<<(k+1))-1)).bit_count()

    def digest(self,section,i):
        at,n,*_=self.tables[section]
        require(0<=i and 32*(i+1)<=n,'native digest row out of bounds')
        return self.take(at+32*i,32)


class Archive:
    window=ExternalAudit.window
    store_names=('keys','positions','perfect')

    def __init__(self,folder,source,mode,*,leaf_hashes=True,mapped=False,meter=True):
        p=Path(folder)
        self.meta=_Sections(p/'common',(COMMON,),mapped=mapped,meter=meter)
        self.map=_Sections(p/(mode+('' if leaf_hashes else '-derived')),(DIRECT,RANK,BLOCK),mapped=mapped,meter=meter)
        identity,self.j,self.g,self.epochs=self.meta.config
        require(self.map.config==[identity,leaf_hashes],'different original native history catalogs')
        self.leaf_hashes=leaf_hashes
        self.store={name:Source(Path(source)/name,mapped=mapped,meter=meter) for name in self.store_names}
        self.hash_calls=0
        self.cut_reads=0
        if self.map.magic==RANK:
            from rank_clock_archive import Routing
            at,n=self.map.tables['children']
            self.selector=Routing.from_reader(self.map.take,at)
            require(self.selector.size==n and self.selector.rows==self.j,'different packed rank clock')
        elif self.map.magic==BLOCK:
            from vindex_pointer_blocks import Routing
            at,n=self.map.tables['children']
            self.selector=Routing(self.map.take,at,n)

    def close(self):
        for f in (self.meta,self.map,*self.store.values()):
            f.close()

    def reset(self):
        self.hash_calls=self.cut_reads=0
        for f in (self.meta,self.map,*self.store.values()):
            f.reset()

    def reads(self):
        files=(self.meta,self.map,*self.store.values())
        return (sum(f.calls for f in files),sum(f.bytes for f in files),sum(len(f.pages) for f in files))

    def _take(self,kind,at,n):
        return self.store[kind].take(at,n)

    def _root_id(self,epoch):
        require(type(epoch) is int and 0<=epoch<=self.epochs,'invalid historical VIndex issuance')
        self.cut_reads+=1
        return self.meta.number('root_ids',epoch)-1

    def root(self,epoch):
        i=self._root_id(epoch)
        return self._hash(i) if i>=0 else EMPTY

    def _children(self,i):
        if self.map.magic!=DIRECT:
            return self.selector.children(i)
        _,_,_,_,right=self.map.tables['children']
        p=self.map.number('children',i)
        return p>>right,p&((1<<right)-1)

    def _leaf(self,i,requested=None,*,key_id=None):
        v=i-self.j
        k=self.meta.rank('leaf_sites',v)-1 if key_id is None else key_id
        offset=self.meta.number('name_offsets',k)
        names=self.store['keys']
        size=int.from_bytes(names.take(offset,2),'big')
        name=names.take(offset+2,size)
        require(valid_name(name),'bad original VIndex name')
        n=self.meta.number('counts',v)
        require(n>0,'empty original VIndex version')
        pos=base=0
        if requested==name:
            pos=self.meta.number('position_starts',k)*8
        if requested==name or not n&(n-1):
            base=self.meta.number('perfect_starts',k)*32
        if n&(n-1):
            value=self.meta.digest('nonperfect_values',self.meta.rank('nonperfect',v)-1)
        else:
            index=2*(n-1)-(n-1).bit_count()+n.bit_length()-1
            value=self._take('perfect',base+32*index,32)
        return name,(pos,base,n,value)

    def _hash(self,i):
        if self.leaf_hashes or i<self.j:
            return self.map.digest('digests',i)
        key,data=self._leaf(i)
        self.hash_calls+=1
        return mpt_leaf(key,data[-1])

    def lookup(self,epoch,key):
        require(valid_name(key),'invalid VIndex request')
        i=self._root_id(epoch)
        if i<0:
            return None,b'',None
        path=[]
        last=-1
        while i<self.j:
            site=self.meta.rank('branch_sites',i)-1
            b=self.meta.number('bits',site)
            require(last<b<8192,'invalid dated native split')
            left,right=self._children(i)
            require(0<=left<self.j+self.g and 0<=right<self.j+self.g,'invalid dated native child')
            i,sib=(right,left) if bit(key,b) else (left,right)
            path.append(varint(b)+self._hash(sib))
            last=b
        other,data=self._leaf(i,key)
        value=data[-1]
        positive=key==other
        guard=b'' if positive else varint(len(other))+other+b' '+value
        return (value if positive else None),guard+b''.join(reversed(path)),(data if positive else None)
