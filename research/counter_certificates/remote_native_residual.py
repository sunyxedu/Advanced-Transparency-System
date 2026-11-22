"""Externalize only non-answer occurrences and rows; the reader checks every reordered value against its own source."""

from bisect import bisect_left,bisect_right
from pathlib import Path
from struct import pack,unpack

from ct_balance_log import route
from ct_semantic_index import varint
from birth_registry import head as birth_head
from single_posting_merkle import leaf
from ct_semantic_index import key_bytes
from cache_reorder_lanes import allocation
from native_reorder_tape import Sender,Receiver,OpenPackage,package,natural
from packed_digit_runs import require
from temporal_native_fold import Row


def named(k,p):
    return pack('>H',len(k))+k+pack('>Q',p)


def parts(v):
    require(len(v)>=10,'short original named tuple')
    size=int.from_bytes(v[:2],'big');k=v[2:size+2];end=size+10
    require(len(v)>=end and key_bytes(k),'invalid original route label')
    return k,int.from_bytes(v[size+2:end],'big'),v[end:]


def key_name(v):
    k,p,_=parts(v);return k,p


def key_route(v):
    k,p,_=parts(v);return route(k),k,p


def row_bytes(v):
    flags=(v.live is not None)+2*(v.retired is not None)
    return (pack('>QIB',v.ordinal,v.born,flags)+(v.live or b'')+
            (b'' if v.retired is None else pack('>I',v.retired)+v.dead))


def row_value(v):
    require(len(v)>=13,'short historical row')
    i,at,flags=unpack('>QIB',v[:13]);v=v[13:]
    require(flags in (1,2,3) and len(v)==32*(flags&1)+36*(flags>>1),'invalid row fields')
    live=v[:32] if flags&1 else None
    return Row(i,at,live,int.from_bytes(v[-36:-32],'big') if flags&2 else None,v[-32:] if flags&2 else None)


class Remote:
    def __init__(self,calendar,hits,grouped,file,mode,cap,*,build=False,cache_limit=0,name_major=True):
        require(mode in ('sha','private','cached','lattice','budget') and 1<=cap<=1<<24,'invalid installed reorder profile')
        self.calendar=calendar;self.hits=hits;self.grouped=grouped;self.mode=mode;self.cap=cap
        self.file=Path(file);self.build=build;self.offset_stream=None;self.n=0;self.metrics={}
        self.db=None;self.name_major=grouped and name_major
        self.counts_hint=None;self.modes=[];self.prefix=None;self.cache_limit=cache_limit
        self.keys=([key_name,key_route,lambda v:row_value(v).ordinal] if self.name_major else
                   [key_name,key_route,key_route,lambda v:row_value(v).ordinal] if grouped else [key_route])
        self.modes=[mode]*len(self.keys)
        if self.name_major:self.modes[-1]='partition'
        self.occ_streams=2 if grouped and not self.name_major else 1
        self.archive=None;self.empty=not build and self.file.stat().st_size==0
        if self.empty:self.streams=[]
        elif build:self.streams=[Sender(fn) for fn in self.keys]
        else:
            self.archive=OpenPackage(file,len(self.keys)+int(self.name_major))
            try:
                if self.name_major:
                    f=self.archive.fds[-1];size=natural(f)
                    require(1<=size<=len(calendar)+1,'wrong proposed issuance extent')
                    self.counts_hint=[natural(f) for _ in range(size)]
                    require(f.read(1)==b'' and sum(self.counts_hint)<1<<64,'invalid original counts')
                self.streams=[Receiver(self.archive.fds[i],key,self.parse_occ if i<self.occ_streams else lambda v:v,
                                   self.modes[i],len(calendar)+1 if self.modes[i]=='partition' else cap,
                                   (1<<64)-1,1100,cache_limit,self.epoch_lane)
                              for i,key in enumerate(self.keys)]
                if self.mode=='budget':
                    require(sum(len(s.exceptions) for s in self.streams)<=cache_limit,'total cache reservation exceeded')
            except BaseException:
                self.archive.close();raise

    def epoch_lane(self,value):
        i=row_value(value).ordinal
        require(self.prefix is not None and i<self.prefix[-1],'unknown native row')
        return bisect_right(self.prefix,i)-1

    def record_counts(self,sizes):self.counts_hint=sizes
    def row_boundaries(self,prefix,epochs,policy):
        self.prefix=prefix;self.epochs=epochs;self.policy=policy

    def parse_occ(self,v):
        k,p,h=parts(v)
        if p in self.hits:
            require(not h,'noncanonical duplicate output digest')
            return v+self.hits[p]
        require(len(h)==32,'missing hidden original digest')
        return v

    def render_occ(self,v):
        _,p,_=parts(v)
        return v[:-32] if p in self.hits else v

    def add(self,k,e,p,h):
        require(not self.empty,'missing external source incidence')
        self.n+=1
        v=named(k,p)+h
        for idx in range(self.occ_streams):self.streams[idx].observe(v)

    def events(self,routed):
        if self.empty:return
        ch=self.streams[int(routed)] if self.grouped and not self.name_major else self.streams[0]
        for value in ch.ordered():
            k,p,h=parts(value)
            require(len(h)==32 and p<self.calendar[-1],'invalid external native incidence')
            epoch=bisect_right(self.calendar,p)+1
            yield (route(k) if routed else k),k,epoch,p,h,None

    def set_offset(self,k,e,j):self.streams[2].observe(named(k,e)+pack('>Q',j))

    def offset(self,k,e):
        if self.offset_stream is None:self.offset_stream=self.streams[2].ordered()
        v=next(self.offset_stream,None)
        require(v is not None,'missing original allocation')
        name,epoch,data=parts(v)
        require((name,epoch)==(k,e) and len(data)==8,'wrong original allocation')
        return int.from_bytes(data,'big')

    def birth(self,v,name,first):self.streams[1].observe(named(name,first))

    def by_birth(self):
        if self.empty:return
        for v in self.streams[1].ordered():
            k,p,end=parts(v)
            require(not end and p<self.calendar[-1],'invalid first occurrence')
            t=bisect_left(self.epochs,bisect_right(self.calendar,p)+1);key=route(k)
            yield key,t,leaf(key,birth_head(self.policy.scope,key,p)).digest

    def row(self,v):self.streams[-1].observe(row_bytes(v))

    def by_row(self):
        if self.empty:return iter(())
        if not self.name_major:
            if self.offset_stream is None:self.offset_stream=self.streams[2].ordered()
            require(next(self.offset_stream,None) is None,'extra original allocation')
        return (row_value(v) for v in self.streams[-1].ordered())

    def finish(self):
        if self.build and self.n==0:
            require(all(not s.values for s in self.streams),'unaccounted residual outputs')
            self.file.write_bytes(b'')
            return dict(advice_bytes=0,reorder_streams={})
        if self.build:
            blocks=[];limits=[0]*len(self.keys)
            if self.mode=='budget':
                perms=[];indices=[]
                for j,s in enumerate(self.streams):
                    if self.modes[j]!='budget':continue
                    order=sorted(range(len(s.values)),key=lambda i:s.key(s.values[i]))
                    ranks=[0]*len(order)
                    for i,k in enumerate(order):ranks[k]=i
                    perms.append(ranks);indices.append(j)
                width,budgets=allocation(perms,self.cache_limit)
                for j,limit in zip(indices,budgets,strict=True):limits[j]=limit
            for i,s in enumerate(self.streams):
                render=self.render_occ if i<self.occ_streams else lambda v:v
                data,cost=s.encode(self.modes[i],self.cap,render,self.epoch_lane,limits[i]);blocks.append(data)
                self.metrics[i]=dict(uncompressed=len(data),**cost)
            if self.name_major:blocks.append(varint(len(self.counts_hint))+b''.join(varint(n) for n in self.counts_hint))
            package(self.file,blocks)
        else:
            for i,s in enumerate(self.streams):
                s.finish()
                self.metrics[i]=dict(count=s.count,passes=s.steps,
                                     original_greedy_width=len(s.greedy.items) if s.fmt in (1,3) else None,cached=len(s.exceptions))
        return dict(advice_bytes=self.file.stat().st_size,reorder_streams=self.metrics)

    def close(self):
        if self.archive is not None:self.archive.close()
