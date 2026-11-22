"""Externalize only non-answer occurrences and rows; the reader checks every reordered value against its own source."""

from bisect import bisect_right
from pathlib import Path
from struct import pack,unpack

from ct_balance_log import route
from ct_semantic_index import key_bytes
from native_reorder_tape import Sender,Receiver,OpenPackage,package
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
    def __init__(self,calendar,hits,grouped,file,mode,cap,*,build=False):
        require(mode in ('sha','private') and 2<=cap<=1<<24,'invalid installed reorder profile')
        self.calendar=calendar;self.hits=hits;self.grouped=grouped;self.mode=mode;self.cap=cap
        self.file=Path(file);self.build=build;self.offset_stream=None;self.n=0;self.metrics={}
        self.db=None
        keys=[key_name,key_route,key_route,lambda v:row_value(v).ordinal] if grouped else [key_route]
        self.archive=None
        if build:self.streams=[Sender(fn) for fn in keys]
        else:
            self.archive=OpenPackage(file,len(keys))
            self.streams=[Receiver(f,key,self.parse_occ if i<(2 if grouped else 1) else lambda v:v,
                                   mode,cap,(1<<64)-1,1100) for i,(key,f) in enumerate(zip(keys,self.archive.fds,strict=True))]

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
        self.n+=1
        v=named(k,p)+h
        for idx in range(2 if self.grouped else 1):self.streams[idx].observe(v)

    def events(self,routed):
        ch=self.streams[int(routed)] if self.grouped else self.streams[0]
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

    def row(self,v):self.streams[3].observe(row_bytes(v))

    def by_row(self):
        if self.offset_stream is None:self.offset_stream=self.streams[2].ordered()
        require(next(self.offset_stream,None) is None,'extra original allocation')
        return (row_value(v) for v in self.streams[3].ordered())

    def finish(self):
        if self.build:
            blocks=[]
            for i,s in enumerate(self.streams):
                render=self.render_occ if i<(2 if self.grouped else 1) else lambda v:v
                data,cost=s.encode(self.mode,self.cap,render);blocks.append(data)
                self.metrics[i]=dict(uncompressed=len(data),**cost)
            package(self.file,blocks)
        else:
            for i,s in enumerate(self.streams):
                s.finish()
                self.metrics[i]=dict(count=s.count,passes=s.steps,
                                     original_greedy_width=len(s.greedy.items) if s.fmt==1 else None)
        return dict(advice_bytes=self.file.stat().st_size,reorder_streams=self.metrics)

    def close(self):
        if self.archive is not None:self.archive.close()
