"""Serve the unmodified RFC raw tree from original frames/offsets and selected native digest words."""

from bisect import bisect_left
from collections import Counter
from hashlib import sha256
import mmap
import os
from pathlib import Path

from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode
from native_parent_words import present
from packed_digit_runs import require
from rank_page_cover import split_size
from raw_rfc_lifetimes import perfect_address,suffix_address
from vindex_dated_storage import _Sections,_packed,_rank,_write


MAGIC=b"RFClife1"


class RawRows:
    """The selected-digest reader owns only original record bytes and their offsets."""
    def __init__(self,folder):
        self.frames=open(Path(folder)/"raw.frames","rb")
        self.offsets=open(Path(folder)/"raw.offsets","rb")
        self.reset()

    def reset(self):
        self.pages=set();self.bytes=self.calls=0;self.provided={}

    def _get(self,file,at,n,label):
        if n:self.pages.update((label,i) for i in range(at//4096,(at+n-1)//4096+1))
        self.calls+=1;self.bytes+=n
        data=os.pread(file.fileno(),n,at);require(len(data)==n,"truncated original record material")
        return data

    def row(self,p):
        if p in self.provided:return self.provided[p]
        off=int.from_bytes(self._get(self.offsets,8*p,8,"offsets"),"big")
        n=int.from_bytes(self._get(self.frames,off,4,"frames"),"big")
        return self._get(self.frames,off+4,n,"frames")

    def close(self):self.frames.close();self.offsets.close()


def identity(dates,roots):
    return sha256(encode([MAGIC,list(dates),list(roots)])).digest()


def _index(universe,ids):
    positions=sorted(ids)
    if not positions:return "empty",_packed([])
    if len(positions)==universe:return "full",_packed([])
    bits=bytearray(universe)
    for i in positions:bits[i]=1
    dense=_rank(bits)
    chosen=_packed(positions)
    holes=_packed(i for i,b in enumerate(bits) if not b)
    return min((("rank",dense),("present",chosen),("absent",holes)),key=lambda v:len(v[1][0]))


def write(plan,kept,path):
    selected=set(kept)
    require(selected.isdisjoint(plan.pin_ids) and all(i==plan.canon[i] for i in selected),
            "retained words must be unique and not already in the paid public heads")
    ids=sorted(selected);total=len(plan.canon)
    lookup,encoded=_index(total,ids)
    repeat=[i for i,v in enumerate(plan.canon) if i!=v]
    alias_mode,alias=_index(total,repeat)
    sections=dict(dates=_packed(plan.dates),spine=_packed(plan.spine_starts),root_id=_packed(plan.root_ids),
                  presence=encoded,alias=alias,alias_id=_packed(plan.canon[i] for i in repeat),
                  words=(b"".join(plan.values[i] for i in ids),[]))
    header=[identity(plan.dates,plan.roots),plan.n,plan.perfect_count,total,lookup,alias_mode]
    sizes=_write(Path(path),MAGIC,header,sections)
    return dict(file_bytes=sum(sizes.values()),selected_words=len(ids),sections=sizes,index=lookup,
                alias_index=alias_mode,duplicate_coordinates=len(repeat))


def write_prefix(plan,kept,path):
    """Exact closed-form form, directly addressed, for a history with no duplicated native content."""
    require(all(i==x for i,x in enumerate(plan.canon)),"prefix-only representation requires unique native coordinates")
    selected=set(kept)
    permanent=sorted(i for i in selected if i<plan.perfect_count)
    cutoff=permanent[-1]+1 if permanent else 0
    require(permanent==[i for i in range(cutoff) if i not in plan.pin_ids],"unequal earliest retained perfect prefix")
    offsets=[0];ids=list(permanent)
    for i,n in enumerate(plan.dates):
        start=plan.perfect_count+plan.spine_starts[i]
        mass=max(0,n.bit_count()-2)
        count=sum(j in selected for j in range(start,start+mass))
        ids.extend(range(start+mass-count,start+mass));offsets.append(offsets[-1]+count)
    require(set(ids)==selected,"unequal contiguous retained right edges")
    sections={"words":(b"".join(plan.values[i] for i in ids),[])}
    if offsets[-1]:sections["retained_suffix_starts"]=_packed(offsets)
    header=[identity(plan.dates,plan.roots),plan.n,plan.perfect_count,len(plan.canon),"native_prefix","empty",cutoff]
    sizes=_write(Path(path),MAGIC,header,sections)
    return dict(file_bytes=sum(sizes.values()),selected_words=len(ids),sections=sizes,index="native_prefix",
                alias_index="empty",duplicate_coordinates=0)


class PrefixIndex:
    list=None
    def __init__(self,table,cutoff,perfect,dates,spine):
        self.cutoff,self.perfect,self.spine,self.dates=cutoff,perfect,spine,dates
        self.heights=sum(1<<(n.bit_length()-1) for n in dates if not n&(n-1))
        self.first=cutoff-self.excluded(cutoff)
        self.extra=([table.number("retained_suffix_starts",i) for i in range(len(dates)+1)]
                    if "retained_suffix_starts" in table.tables else None)

    def excluded(self,address):
        # Root at a perfect prefix of width 2^h is always at address 2^(h+1)-2.
        count=(address+1).bit_length()-1
        return (self.heights&((1<<count)-1)).bit_count()

    def at(self,i,epoch):
        if i<self.perfect:return i<self.cutoff,i-self.excluded(i)
        if self.extra is None:return False,0
        a,b=self.extra[epoch:epoch+2]
        rank=i-self.perfect-self.spine[epoch]
        end=max(0,self.dates[epoch].bit_count()-2)
        start=end-(b-a)
        return start<=rank<end,self.first+a+rank-start


def write_two_prefixes(plan,kept,path):
    """Separate contiguous classes of canonical raw leaves, perfect interiors and retained right-edge words."""
    require(all(i==x for i,x in enumerate(plan.canon)),"two-prefix encoding needs distinct native coordinates")
    eligible=([i for i in range(plan.perfect_count) if plan.span_size(i)>1 and i not in plan.pin_ids],
              [i for i in range(plan.perfect_count) if plan.span_size(i)==1 and i not in plan.pin_ids])
    ids=[];quota=[]
    for rows in eligible:
        chosen=[i for i in rows if i in kept]
        require(chosen==rows[:len(chosen)],"earlier original level class not retained")
        ids.extend(chosen);quota.append(len(chosen))
    offsets=[0]
    for t,n in enumerate(plan.dates):
        start=plan.perfect_count+plan.spine_starts[t]
        stop=start+max(0,n.bit_count()-2)
        count=sum(i in kept for i in range(start,stop))
        ids.extend(range(stop-count,stop));offsets.append(offsets[-1]+count)
    require(set(ids)==set(kept),"not a two-prefix original RFC cache")
    sec={"words":(b"".join(plan.values[i] for i in ids),[])}
    if offsets[-1]:sec["retained_suffix_starts"]=_packed(offsets)
    cfg=[identity(plan.dates,plan.roots),plan.n,plan.perfect_count,len(plan.canon),"two_prefixes","empty",*quota]
    sizes=_write(Path(path),MAGIC,cfg,sec)
    return dict(file_bytes=sum(sizes.values()),selected_words=len(ids),sections=sizes,index="two_prefixes",
                retained_perfect_interiors=quota[0],retained_leaf_hashes=quota[1])


class TwoPrefixIndex(PrefixIndex):
    def __init__(self,table,proper,leaves,perfect,dates,spine):
        super().__init__(table,0,perfect,dates,spine)
        self.proper,self.leaves=proper,leaves
        self.first=proper+leaves
        self.first_is_held=int(1 in dates)

    def at_term(self,i,epoch,a,w):
        if i>=self.perfect:return super().at(i,epoch)
        if w==1:
            idx=a-(self.first_is_held and a>0)
            return idx<self.leaves,self.proper+idx
        idx=i-(a+w)
        # The compressed interior-only ID of a perfect dated root 2^k is 2^k-2.
        bound=(idx+1).bit_length()
        idx-=(self.heights&~1&((1<<bound)-1)).bit_count()
        return idx<self.proper,idx


def write_levels(plan,kept,path):
    require(all(i==x for i,x in enumerate(plan.canon)),"level arithmetic requires unique original native coordinates")
    ids=[];levels=[0]
    for h in range(plan.n.bit_length()):
        w=1<<h;omitted=False
        for end in range(w,plan.n+1,w):
            v=perfect_address(end,h)
            if v in plan.pin_ids:continue
            if v in kept:
                require(not omitted,"nonprefix retained native level")
                ids.append(v)
            else:omitted=True
        levels.append(len(ids))
    offsets=[0]
    for t,n in enumerate(plan.dates):
        a=plan.perfect_count+plan.spine_starts[t]
        b=a+max(0,n.bit_count()-2)
        latter=sum(i in kept for i in range(a,b))
        ids.extend(range(b-latter,b));offsets.append(offsets[-1]+latter)
    require(set(ids)==set(kept),"unsupported original nonperfect selection")
    sec={"levels":_packed(levels),"words":(b"".join(plan.values[i] for i in ids),[])}
    if offsets[-1]:sec["retained_suffix_starts"]=_packed(offsets)
    cfg=[identity(plan.dates,plan.roots),plan.n,plan.perfect_count,len(plan.canon),"height_prefixes","empty"]
    sizes=_write(Path(path),MAGIC,cfg,sec)
    return dict(file_bytes=sum(sizes.values()),selected_words=len(ids),sections=sizes,index="height_prefixes",
                retained_per_height=[b-a for a,b in zip(levels,levels[1:])])


class LevelIndex(PrefixIndex):
    def __init__(self,table,perfect,dates,spine):
        super().__init__(table,0,perfect,dates,spine)
        self.offset=[table.number("levels",i) for i in range(table.tables["levels"][2])]
        self.first=self.offset[-1]

    def at_term(self,i,epoch,start,size):
        if i>=self.perfect:return super().at(i,epoch)
        h=size.bit_length()-1;ordinal=start>>h
        rank=ordinal-int(bool((self.heights>>h)&1) and ordinal>0)
        a,b=self.offset[h:h+2]
        return rank<b-a,a+rank


class Index:
    def __init__(self,table,key,mode):
        self.table,self.key,self.mode=table,key,mode
        # These are explicit file-backed metadata loaded once per service instance, not cached hash words.
        self.list=([table.number(key,i) for i in range(table.tables[key][2])]
                   if mode in ("present","absent") else None)

    def at(self,i):
        if self.mode=="empty":return False,0
        if self.mode=="full":return True,i
        if self.mode=="rank":
            yes,rank=present(self.table,self.key,i)
            return yes,rank-int(yes)
        j=bisect_left(self.list,i)
        found=j<len(self.list) and self.list[j]==i
        return (found,j) if self.mode=="present" else (not found,i-j)


class Store:
    def __init__(self,folder,file,dates,pins):
        self.table=_Sections(Path(file),(MAGIC,),mapped=True,meter=True)
        self.raw=RawRows(folder)
        try:
            ident,self.n,self.perfect,self.total,keep,alias,*extra=self.table.config
            self.dates=tuple(dates);self.pins=tuple(pins)
            require(ident==identity(dates,pins) and len(dates)==len(pins),"different paid original calendar")
            self.prefix=keep in ("native_prefix","two_prefixes","height_prefixes")
            self.level=keep=="height_prefixes"
            self.two=keep=="two_prefixes"
            self.alias=Index(self.table,"alias",alias)
            if self.prefix:
                self.spine=[0];self.held={}
                for n,r in zip(dates,pins,strict=True):
                    self.spine.append(self.spine[-1]+n.bit_count()-1)
                    key=self.perfect+self.spine[-1]-1 if n&(n-1) else 2*n-2
                    self.held[key]=r
                if self.level:self.keep=LevelIndex(self.table,self.perfect,dates,self.spine)
                elif self.two:self.keep=TwoPrefixIndex(self.table,*extra,self.perfect,dates,self.spine)
                else:self.keep=PrefixIndex(self.table,extra[0],self.perfect,dates,self.spine)
            else:
                require(list(dates)==[self.table.number("dates",i) for i in range(len(dates))],
                        "different original raw offsets")
                self.spine=[self.table.number("spine",i) for i in range(len(dates)+1)]
                self.held={self.table.number("root_id",i):v for i,v in enumerate(pins)}
                self.keep=Index(self.table,"presence",keep)
        except BaseException:
            self.close();raise
        self.reset()

    def close(self):self.raw.close();self.table.close()

    def reset(self):
        self.table.reset();self.raw.reset();self.memo={};self.work=Counter()

    def cut(self,epoch):
        require(0<=epoch<len(self.dates),"unissued original raw date")
        return Cut(self,epoch)

    def cost(self):
        return dict(self.work,word_file_bytes_read=self.table.bytes,word_file_calls=self.table.calls,
                    word_file_pages=len(self.table.pages),raw_source_bytes_read=self.raw.bytes,
                    raw_source_calls=self.raw.calls,raw_source_pages=len(self.raw.pages))

    def identified(self,address):
        duplicate,ix=self.alias.at(address)
        return self.table.number("alias_id",ix) if duplicate else address

    def value(self,cut,start,size):
        address=cut.address(start,size)
        key=self.identified(address)
        h=self.memo.get(key)
        if h is not None:return h
        if key in self.held:
            h=self.held[key];self.work["pin_reads"]+=1
        else:
            if self.two or self.level:retained,ix=self.keep.at_term(key,cut.epoch,start,size)
            elif self.prefix:retained,ix=self.keep.at(key,cut.epoch)
            else:retained,ix=self.keep.at(key)
            if retained:
                h=self.table.digest("words",ix);self.work["native_digest_reads"]+=1
            elif size==1:
                row=self.raw.row(start);h=TreeHash.leaf(row)
                self.work["leaf_hashes"]+=1;self.work["raw_leaf_payload_bytes"]+=len(row)
                self.work["sha_blocks"]+=(1+len(row)+9+63)//64
            else:
                k=split_size(size)
                h=TreeHash.join(self.value(cut,start,k),self.value(cut,start+k,size-k))
                self.work["join_hashes"]+=1;self.work["sha_blocks"]+=2
        self.memo[key]=h
        return h


class Cut:
    def __init__(self,store,epoch):
        self.store,self.epoch,self.n=store,epoch,store.dates[epoch]
        self.root=store.pins[epoch]

    def address(self,a,w):
        require(0<=a and 0<w and a+w<=self.n,"invalid raw tree coordinate")
        if not w&(w-1):
            require(not a%w,"unaligned original raw subtree")
            return perfect_address(a+w,w.bit_length()-1)
        return self.store.perfect+self.store.spine[self.epoch]+suffix_address(self.n,a,w)

    def subroot(self,a,w):return self.store.value(self,a,w)

    def restore(self):
        # Materialize EVERY native term, even below an already available root and below hits.
        for p in range(self.n):
            self.subroot(p,1);width=2
            while (p+1)%width==0:
                self.subroot(p+1-width,width);width*=2
        size=0
        for h in range(self.n.bit_length()):
            part=1<<h
            if self.n&part:
                size+=part
                if size!=part:self.subroot(self.n-size,size)
        return self.subroot(0,self.n)


class AllPerfect:
    """The unmodified dense arithmetic perfect file. The required nonperfect right tail is computed per query."""
    def __init__(self,folder,dates,pins,*,mapped=False):
        self.file=open(Path(folder)/"raw.perfect","rb")
        self.mapping=mmap.mmap(self.file.fileno(),0,access=mmap.ACCESS_READ) if mapped else None
        self.raw=RawRows(folder);self.dates=tuple(dates);self.pins=tuple(pins)
        self.paid=dict(zip(dates,pins,strict=True))
        self.reset()

    def close(self):
        if self.mapping is not None:self.mapping.close()
        self.file.close();self.raw.close()

    def reset(self):self.memo={};self.raw.reset();self.pages=set();self.work=Counter()

    def cut(self,epoch):return Cut(self,epoch)

    def value(self,cut,start,size):
        key=(start,size)
        if key in self.memo:return self.memo[key]
        if start==0 and size in self.paid:
            h=self.paid[size];self.work["pin_reads"]+=1
        elif size&(size-1):
            left=split_size(size)
            h=TreeHash.join(self.value(cut,start,left),self.value(cut,start+left,size-left))
            self.work["join_hashes"]+=1;self.work["sha_blocks"]+=2
        else:
            require(start%size==0,"misaligned dense control")
            idx=perfect_address(start+size,size.bit_length()-1);at=32*idx
            h=self.mapping[at:at+32] if self.mapping is not None else os.pread(self.file.fileno(),32,at)
            require(len(h)==32,"missing native perfect word")
            self.pages.add(at//4096);self.work["native_digest_reads"]+=1
        self.memo[key]=h;return h

    def cost(self):
        return dict(self.work,word_file_bytes_read=32*self.work["native_digest_reads"],
                    word_file_pages=len(self.pages),raw_source_bytes_read=self.raw.bytes,
                    raw_source_calls=self.raw.calls,raw_source_pages=len(self.raw.pages))
