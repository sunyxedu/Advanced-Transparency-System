"""Direct per-height hash runs for a chosen subset of the original RFC complete subtree operands."""

from bisect import bisect_right
from collections import Counter
from hashlib import sha256
import mmap
import os
from pathlib import Path
from struct import Struct
import sys
from tempfile import NamedTemporaryFile

from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode
from packed_digit_runs import require
from rank_page_cover import split_size
from raw_rfc_lifetime_store import RawRows


HEADER=Struct(">8sQQ32sBBB")
MAGIC=b"RPrice01"


def identity(dates,roots):return sha256(encode([MAGIC,dates,roots])).digest()


def width(v):return max(1,(v.bit_length()+7)//8)


def write(path,plan,selected):
    require(all(0<=i<plan.perfect_count for i in selected) and not plan.pin_ids.intersection(selected),
            "expected unpaid genuine complete RFC words")
    heights=plan.n.bit_length();perm=[[] for _ in range(heights)]
    for i in selected:
        size=plan.span_size(i);z=size.bit_length()-1;a=plan._first[i]
        require(size==(1<<z) and a%size==0,"invalid saved complete block")
        perm[z].append((a>>z,i))
    runs=[];words=[];sw=width(plan.n);rw=width(len(selected));body=bytearray()
    for level in perm:
        level.sort()
        prior=-2
        ranges=[]
        for pos,i in level:
            if pos!=prior+1:ranges.append([pos,pos+1,len(words)])
            else:ranges[-1][1]=pos+1
            words.append(plan.values[i]);prior=pos
        runs.append(len(ranges))
        for a,b,m in ranges:body.extend(a.to_bytes(sw,'big')+b.to_bytes(sw,'big')+m.to_bytes(rw,'big'))
    path=Path(path);path.parent.mkdir(exist_ok=True,parents=True)
    with NamedTemporaryFile(dir=path.parent,delete=False) as f:
        tmp=Path(f.name)
        f.write(HEADER.pack(MAGIC,plan.n,len(selected),identity(plan.dates,plan.roots),heights,sw,rw))
        for count in runs:f.write(count.to_bytes(sw,'big'))
        f.write(body);f.writelines(words)
    try:os.replace(tmp,path)
    finally:tmp.unlink(missing_ok=True)
    return dict(bytes=path.stat().st_size,words=len(words),ranges=sum(runs),ranges_per_height=runs)


class Store:
    def __init__(self,folder,path,dates,roots,*,mapped=False,raw_rows=None):
        self.raw=RawRows(folder) if raw_rows is None else raw_rows;self.file=Path(path).open('rb');self.mapping=None
        try:
            tag,n,count,ident,h,sw,rw=HEADER.unpack(self.file.read(HEADER.size))
            require(tag==MAGIC and n==dates[-1] and h==n.bit_length() and sw==width(n) and rw==width(count)
                    and ident==identity(dates,roots),"unrelated chronological range archive")
            self.dates=tuple(dates);self.pins=tuple(roots);self.paid=dict(zip(dates,roots,strict=True))
            counts=self.file.read(h*sw);require(len(counts)==h*sw,"short native height directory")
            self.levels=[];word=0
            for j in range(h):
                amount=int.from_bytes(counts[j*sw:(j+1)*sw],'big')
                require(amount<=n>>j,"excessive native ranges")
                stride=2*sw+rw;data=self.file.read(stride*amount);require(len(data)==stride*amount,"short range array")
                starts=[];ends=[];offsets=[]
                for i in range(0,len(data),stride):
                    a=int.from_bytes(data[i:i+sw],'big');b=int.from_bytes(data[i+sw:i+2*sw],'big')
                    off=int.from_bytes(data[i+2*sw:i+stride],'big')
                    require((not ends or ends[-1]<a) and 0<=a<b<=n>>j and off==word,"invalid historical range")
                    starts.append(a);ends.append(b);offsets.append(off);word+=b-a
                self.levels.append((starts,ends,offsets))
            self.begin=self.file.tell()
            require(word==count and os.fstat(self.file.fileno()).st_size==self.begin+32*count,
                    "incorrect stored raw hash extent")
            if mapped:self.mapping=mmap.mmap(self.file.fileno(),0,access=mmap.ACCESS_READ)
            self.lookup_memory=sum(sys.getsizeof(ls)+sum(map(sys.getsizeof,ls)) for level in self.levels for ls in level)
        except BaseException:
            self.file.close();self.raw.close();raise
        self.reset()

    def reset(self):
        self.memo={};self.raw.reset();self.work=Counter();self.pages=set()

    def close(self):
        if self.mapping is not None:self.mapping.close()
        self.file.close();self.raw.close()

    def cut(self,e):
        require(0<=e<len(self.dates),"unknown original date")
        return Cut(self,self.dates[e],self.pins[e])

    def cost(self):
        return dict(self.work,raw_source_bytes_read=self.raw.bytes,raw_source_pages=len(self.raw.pages),
                    word_file_pages=len(self.pages))

    def at(self,z,idx):
        starts,ends,offsets=self.levels[z]
        if not starts:return None
        i=0 if len(starts)==1 else bisect_right(starts,idx)-1
        if i<0 or not starts[i]<=idx<ends[i]:return None
        pos=self.begin+32*(offsets[i]+idx-starts[i]);self.pages.add(pos//4096)
        if pos%4096>4064:self.pages.add(pos//4096+1)
        self.work["word_reads"]+=1
        result=self.mapping[pos:pos+32] if self.mapping is not None else os.pread(self.file.fileno(),32,pos)
        require(len(result)==32,"truncated historical word")
        return result

    def value(self,a,n):
        key=a,n
        if key in self.memo:return self.memo[key]
        if a==0 and n in self.paid:v=self.paid[n]
        else:
            v=self.at(n.bit_length()-1,a//n) if n&(n-1)==0 and a%n==0 else None
            if v is None:
                if n==1:
                    row=self.raw.row(a);v=TreeHash.leaf(row)
                    self.work["leaf_hashes"]+=1;self.work["sha_blocks"]+=(len(row)+73)//64
                else:
                    k=split_size(n);v=TreeHash.join(self.value(a,k),self.value(a+k,n-k))
                    self.work["join_hashes"]+=1;self.work["sha_blocks"]+=2
        self.memo[key]=v
        return v


class Cut:
    def __init__(self,owner,n,root):self.owner=owner;self.n=n;self.root=root
    def subroot(self,a,n):
        require(type(a) is int and type(n) is int and 0<=a and 0<n<=self.n-a,"old raw range outside original scope")
        return self.owner.value(a,n)
