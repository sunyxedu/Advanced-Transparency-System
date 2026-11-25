"""Append one ordinal per touched spatial prefix and release, including simultaneous sibling hits."""

from bisect import bisect_left
import os
from pathlib import Path
from struct import Struct
from tempfile import TemporaryDirectory

from backward_radix_nav import Geometry
from backward_radix_nav_posts import Posting,Samples
from backward_radix_nav_wire import HEADER,FrozenNavigation,Source,bytes_for,plan,writer_lists,write as write_lists
import batch_spine_relation as relation
from packed_digit_runs import require
from vindex_dated_storage import _packed


FOOT=Struct(">8sQQQBB")
MAGIC=b"SpTime01"


class SortedBatch:
    """A word-sized sample block, with exact predecessor search on the maxima."""
    def __init__(self,slots,width=64):
        self.slots=slots
        self.width=width
        self.samples=None
        if len(slots)>=width:
            self.samples=Samples(width)
            for at in range(width-1,len(slots),width):self.samples.append(slots[at])

    def witness(self,z,prefix):
        """Index of one true changed slot in this prefix, or None."""
        require(type(z) is int and z>=0 and type(prefix) is int and prefix>=0,"invalid sampled prefix")
        if z>=self.width:return 0 if self.slots and not prefix else None
        k=prefix<<z
        if k>=1<<self.width:return None
        first=(self.samples.rank(k-1)*self.width if k and self.samples else 0)
        at=bisect_left(self.slots,k,first,min(len(self.slots),first+self.width))
        return at if at<len(self.slots) and self.slots[at]>>z==prefix else None


class Queries:
    def previous(self,epoch,z,prefix):
        """Latest real publication at or before epoch in spatial prefix (z,prefix)."""
        require(type(epoch) is int and -1<=epoch<self.releases and type(z) is int and z>=0
                and type(prefix) is int and prefix>=0,"invalid historical prefix request")
        if epoch<0 or not self.slots or z<self.height and prefix>(self.slots-1)>>z:return None
        rank=self._clock(epoch)
        if z>=self.height:return self._epoch(rank) if rank and not prefix else None
        route=[]
        while z<self.height:
            stop=self.geometry.step[z]
            route.append(self._posting(z,stop,prefix))
            prefix>>=stop-z
            z=stop
        for edge in reversed(route):
            rank=edge.rank(rank)
            if not rank:return None
        for edge in route:rank=edge.select(rank)
        return self._epoch(rank)


class Clocks(Queries):
    def __init__(self,profile=1,jump_exponent=4,word_bits=64):
        self.geometry=Geometry(profile,jump_exponent,word_bits)
        self.height=self.slots=self.count=self.releases=0
        self.counts=[]
        self.lists={}
        self.rank=[]
        self.select=[]
        self.visits=0
        self.entries=0

    def _clock(self,epoch):return self.rank[epoch]
    def _epoch(self,rank):return self.select[rank-1]
    def _posting(self,z,upper,prefix):return self.lists[z,upper][prefix]

    def append(self,slots):
        """slots must be in increasing order. New slots are consecutive from the previous high-water mark."""
        slots=tuple(slots)
        limit=1<<self.geometry.width
        require(self.releases+1<limit and all(type(s) is int and 0<=s<limit-1 for s in slots)
                and all(a<b for a,b in zip(slots,slots[1:])),"invalid batch prefix-clock history")
        start=bisect_left(slots,self.slots)
        final_slots=slots[-1]+1 if start<len(slots) else self.slots
        require(final_slots-self.slots==len(slots)-start,"skipped a historical slot birth")
        next_clock=self.count+bool(slots)
        height=max(0,final_slots-1).bit_length()
        for z in range(self.height,height):
            self.counts.append([self.count])
            for upper in self.geometry.edges[z]:
                self.lists[z,upper]=[Posting(self.geometry.cap(z),self.geometry.width,self.count)]
        last=None
        for s in slots:
            top=height if last is None else (s^last).bit_length()
            for z in reversed(range(top)):
                group=s>>z
                counts=self.counts[z]
                if group==len(counts):counts.append(0)
                counts[group]+=1
                self.visits+=1
                for upper in self.geometry.edges[z]:
                    posts=self.lists[z,upper]
                    if group==len(posts):posts.append(Posting(self.geometry.cap(z),self.geometry.width))
                    index=next_clock if upper>=height else self.counts[upper][s>>upper]
                    posts[group].append(index)
                    self.entries+=1
            last=s
        if slots:self.select.append(self.releases)
        self.rank.append(next_clock)
        self.height,self.slots,self.count=height,final_slots,next_clock
        self.releases+=1

    def write(self,folder,*,format="auto"):
        """Atomically replace a single seekable archive, including the empty-release calendar."""
        dest=Path(folder)
        dest.mkdir(parents=True,exist_ok=True)
        with TemporaryDirectory(dir=dest) as stage:
            file=Path(stage)/'times'
            require(format in ("auto","relative","matrix"),"unknown frozen batch-clock layout")
            use_matrix=format=="matrix"
            if format=="auto" and relation.eligible(self):
                addr=bytes_for(self.count)
                size=items=0
                for post in writer_lists(self):
                    size+=plan(post,addr).size
                    items+=1
                use_matrix=relation.estimate(self)<HEADER.size+size+(items+1)*bytes_for(size)
            stats=relation.write(self,file) if use_matrix else write_lists(self,file,format="postings",batch_clock=True)
            # A fully occupied real calendar is implicit. Other calendars provide O(1) rank and select.
            rw=sw=0
            with file.open('ab') as f:
                nav_size=f.tell()
                if self.count!=self.releases:
                    forward,(_,rw)=_packed(self.rank)
                    backward,(_,sw)=_packed(self.select)
                    f.write(forward)
                    f.write(backward)
                f.write(FOOT.pack(MAGIC,nav_size,self.releases,self.count,rw,sw))
            size=file.stat().st_size
            os.replace(file,dest/'prefix.times')
        return {**stats,'prefix_bytes':nav_size,'calendar_bytes':size-nav_size,'file_bytes':size,
                'touched_nonroot_prefixes':self.visits,'post_appends':self.entries}


class Slice:
    """Give the existing posting reader its exact standalone extent without mapping a second file."""
    def __init__(self,source,size):
        self.backing=source
        self.size=size

    @property
    def calls(self):return self.backing.calls

    @property
    def bytes(self):return self.backing.bytes

    def read(self,a,n):
        require(0<=a<=self.size-n,"batch clock access outside prefix data")
        return self.backing.read(a,n)

    def number(self,a,n):return int.from_bytes(self.read(a,n),"little")
    def close(self):self.backing.close()


class FrozenClocks(Queries):
    @classmethod
    def open(cls,folder,*,indexed=True,access="mmap",cache_lists=256):
        source=Source(Path(folder)/'prefix.times',access)
        try:return cls(source,indexed,cache_lists)
        except BaseException:
            source.close()
            raise

    def __init__(self,source,indexed,cache_lists):
        self.source=source
        magic,n,epochs,count,self.rw,self.sw=FOOT.unpack(source.read(source.size-FOOT.size,FOOT.size))
        require(magic==MAGIC and count<=epochs and 0<=self.sw<=64 and 0<=self.rw<=64
                and (count<epochs or self.rw==self.sw==0),"invalid batch-prefix calendar")
        self.forward=n
        self.backward=n+(epochs*self.rw+7)//8
        require(self.backward+(count*self.sw+7)//8+FOOT.size==source.size,"incomplete prefix-clock file")
        extent=Slice(source,n)
        self.matrix=extent.read(0,8)==relation.MAGIC
        self.nav=relation.Matrix(extent,indexed,cache_lists) if self.matrix else FrozenNavigation(
            extent,indexed,cache_lists,batch_clock=True)
        require(self.nav.count==count,"prefix clocks and publication chronology disagree")
        self.geometry=Geometry(self.nav.profile,self.nav.exponent,self.nav.width) if self.matrix else self.nav.geometry
        self.count,self.releases,self.height,self.slots=count,epochs,self.nav.height,self.nav.slots

    def previous(self,epoch,z,prefix):
        if not self.matrix:return super().previous(epoch,z,prefix)
        require(type(epoch) is int and -1<=epoch<self.releases and type(z) is int and z>=0
                and type(prefix) is int and prefix>=0,"invalid historical prefix request")
        if epoch<0:return None
        rank=self.nav.previous(self._clock(epoch),z,prefix)
        return self._epoch(rank) if rank else None

    def _position(self,start,i,w):
        if not w:return 0
        offset,shift=divmod(i*w,8)
        return (self.source.number(start+offset,(shift+w+7)//8)>>shift)&((1<<w)-1)

    def _epoch(self,rank):
        return rank-1 if self.count==self.releases else self._position(self.backward,rank-1,self.sw)

    def _clock(self,epoch):
        return epoch+1 if self.count==self.releases else self._position(self.forward,epoch,self.rw)

    def _posting(self,z,upper,prefix):return self.nav._posting(z,upper,prefix)
    def close(self):self.nav.close()
    def __enter__(self):return self
    def __exit__(self,*_):self.close()
