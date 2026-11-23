"""Bulk-build every original insert-only Patricia version with buffered depth channels and immutable pointers."""

from collections import defaultdict
from contextlib import ExitStack
from dataclasses import dataclass
from heapq import merge
from itertools import groupby
from pathlib import Path
from struct import Struct

from packed_digit_runs import require
import single_posting_merkle as pat


MAX=(1<<64)-1
BIRTH=Struct('>32sQ')
TOPO=Struct('>32sH32sQQ')  # minimum key, bit/256, maximum key, activation epoch, first occupied epoch
ROUTE=Struct('>32sQQH32sB')  # sender, [start,stop), destination depth+1, destination key and side
ROSTER=Struct('>H32sBQQH')  # sorted by destination depth+1, key, side, active start
EDGE=Struct('>32sQQ32s')  # local key, source epoch, immutable version pointer, digest
NODE=Struct('>HQQ32s')  # bit/256, child pointers or terminal payload pointer, digest
ROOT=Struct('>Q32s')
SENTINEL=bytes(32)
LENGTH=Struct('>I')


def records(path,form,stats=None):
    with path.open('rb') as src:
        while True:
            chunk=src.read(form.size*max(1,8192//form.size))
            if not chunk:return
            require(len(chunk)%form.size==0,'truncated external records')
            if stats is not None:stats['logical_read_bytes']+=len(chunk)
            yield from form.iter_unpack(chunk)


def external_sort(source,dest,width,capacity,fanin,stats):
    """Sort big-endian fixed records without retaining the file-name list of all disk runs."""
    require(capacity>=2 and fanin>=2,'invalid external sort workspace')
    prefix=dest.name+'.run';stage=count=0;buf=[]
    def run(p,i):return dest.parent/f'{prefix}-{p}-{i}'
    def framed(v):return LENGTH.pack(len(v))+v if width is None else v
    def spill():
        nonlocal count
        buf.sort();blob=b''.join(framed(v) for v in buf);run(0,count).write_bytes(blob);stats['logical_write_bytes']+=len(blob)
        count+=1;buf.clear()
    for data in source:
        require(type(data)is bytes and (0<len(data)<=2048 if width is None else len(data)==width),'invalid external sort record');buf.append(data)
        if len(buf)==capacity:spill()
    if buf:spill()
    if not count:dest.write_bytes(b'');return
    form=Struct(f'>{width}s') if width is not None else None
    while count>1:
        for j,lo in enumerate(range(0,count,fanin)):
            paths=[run(stage,z) for z in range(lo,min(count,lo+fanin))]
            with run(stage+1,j).open('wb') as out:
                streams=(records(path,form,stats) if form else variable_records(path,stats) for path in paths)
                for data, in merge(*streams):
                    external=framed(data);out.write(external);stats['logical_write_bytes']+=len(external)
            for path in paths:path.unlink()
        count=(count+fanin-1)//fanin;stage+=1
    run(stage,0).replace(dest);stats['sort_merge_passes']+=stage


def variable_records(path,stats):
    with path.open('rb') as file:
        while True:
            prefix=file.read(LENGTH.size)
            if not prefix:return
            require(len(prefix)==LENGTH.size,'truncated variable record size');n,=LENGTH.unpack(prefix)
            require(0<n<=2048,'oversized occurrence row');data=file.read(n);require(len(data)==n,'truncated occurrence')
            stats['logical_read_bytes']+=LENGTH.size+n;yield (data,)


class Fan:
    def __init__(self,stack,scratch,stats,prefix):
        self.stack,self.scratch,self.stats,self.prefix=stack,scratch,stats,prefix
        self.files={}

    def write(self,key,data):
        if key not in self.files:
            path=self.scratch/(self.prefix+'-'+'-'.join(map(str,key))+'.bin')
            self.files[key]=self.stack.enter_context(path.open('wb'));self.stats['nonempty_output_streams']+=1
        self.files[key].write(data);self.stats['logical_write_bytes']+=len(data)


class Peek:
    def __init__(self,stream):self.stream=iter(stream);self.value=next(self.stream,None)

    def take(self):
        require(self.value is not None,'missing buffered input');old=self.value;self.value=next(self.stream,None);return old


def final_topology(birth_file,stats):
    waiting=[];node=None;previous=-1
    def fork(bit,left,right):
        require(left[2]<right[0] and bit<min(left[1],right[1]),'invalid static Patricia split')
        return left[0],bit,right[2],max(left[4],right[4]),min(left[4],right[4])
    for key,activation in records(birth_file,BIRTH,stats):
        value=int.from_bytes(key,'big');require(value>previous and 0<activation<MAX,'unsorted routed birth')
        leaf=key,256,key,activation,activation
        yield TOPO.pack(*leaf)
        if node is not None:
            bit=256-(previous^value).bit_length()
            while waiting and waiting[-1][0]>bit:
                old,left=waiting.pop();node=fork(old,left,node);yield TOPO.pack(*node)
            require(not waiting or waiting[-1][0]<bit,'repeated pending binary split')
            waiting.append((bit,node))
        node,previous=leaf,value
    while waiting:
        bit,left=waiting.pop();node=fork(bit,left,node);yield TOPO.pack(*node)


@dataclass(slots=True)
class Ancestor:
    lo:bytes
    bit:int
    hi:bytes
    birth:int
    earlier:object


def lifetimes(topology,scratch,stats,capacity,fanin):
    active=[];levels=set()
    with ExitStack() as contexts:
        outgoing=Fan(contexts,scratch,stats,'routes')
        def rows():
            for lo,bit,hi,birth,_ in records(topology,TOPO,stats):
                while active and (lo>active[-1].hi or bit<=active[-1].bit):active.pop()
                if active:require(active[-1].lo<=lo<=hi<=active[-1].hi,'invalid preorder interval')
                direct=active[-1] if active else None;older=direct
                while older and older.birth>=birth:older=older.earlier
                a=direct;hi_time=MAX;segments=[]
                while a:
                    low_time=max(birth,a.birth)
                    if low_time<hi_time:
                        side=pat.direction(int.from_bytes(lo,'big'),a.bit)
                        segments.append((low_time,hi_time,a.bit+1,a.lo,side))
                    if a.birth<=birth:break
                    hi_time=a.birth;a=a.earlier
                if a is None:segments.append((birth,hi_time,0,SENTINEL,0))
                for start,stop,destination,parent,side in reversed(segments):
                    outgoing.write((bit+1,),ROUTE.pack(lo,start,stop,destination,parent,side))
                    stats['parent_intervals']+=1
                    yield ROSTER.pack(destination,parent,side,start,stop,bit+1)
                levels.add(bit+1)
                if bit<256:active.append(Ancestor(lo,bit,hi,birth,older))
        external_sort(rows(),scratch/'roster.bin',ROSTER.size,capacity,fanin,stats)
    with ExitStack() as contexts:
        by_level=Fan(contexts,scratch,stats,'incoming')
        for record in records(scratch/'roster.bin',ROSTER,stats):by_level.write((record[0],),ROSTER.pack(*record))
    return sorted(levels,reverse=True)


def route(changes,plans,depth,writers,stats):
    events=Peek(changes);state=None
    for _,start,stop,dest,parent,side in plans:
        require(events.value is None or events.value[0]>=start,'unrouted older version')
        if events.value is not None and events.value[0]==start:
            _,ptr,h=events.take();state=ptr,h
        else:
            require(state is not None,'unknown child at historical edge change');stats['unchanged_child_seeds']+=1
        writers.write((depth,dest,side),EDGE.pack(parent,start,*state));stats['timeline_messages']+=1
        previous=start
        while events.value is not None and events.value[0]<stop:
            time,ptr,h=events.take();require(time>previous,'unordered native update');previous=time;state=ptr,h
            writers.write((depth,dest,side),EDGE.pack(parent,time,ptr,h));stats['timeline_messages']+=1
    require(events.value is None,'extra historical node version')


class Channels:
    def __init__(self,scratch,dest,stats):self.scratch,self.dest,self.stats=scratch,dest,stats;self.readers={}

    def side(self,parent,side,intervals):
        prev=0;previous_source=258
        for dest,key,s,start,stop,origin in intervals:
            require(dest==self.dest and key==parent and s==side and start<stop and
                    (not prev or start==prev) and origin<previous_source,'incorrect historical child sequence')
            prev,previous_source=stop,origin;idx=(origin,side)
            if idx not in self.readers:
                self.readers[idx]=Peek(records(self.scratch/f'edge-{origin}-{dest}-{side}.bin',EDGE,self.stats))
            source=self.readers[idx]
            require(source.value is not None and source.value[:2]==(parent,start),'missing first child digest at active edge')
            time=start-1
            while source.value is not None and source.value[0]==parent:
                _,t,ptr,h=source.take();require(time<t<stop,'overlapping child versions');time=t
                yield t,ptr,h
        if prev:require(prev==MAX,'truncated child validity')

    def done(self):require(all(r.value is None for r in self.readers.values()),'unconsumed native history stream')


def combined(bit,left,right,store,stats):
    a,b=Peek(left),Peek(right);l=r=None
    while a.value is not None or b.value is not None:
        t=min(a.value[0] if a.value else MAX,b.value[0] if b.value else MAX)
        if a.value is not None and a.value[0]==t:_,*l=a.take()
        if b.value is not None and b.value[0]==t:_,*r=b.take()
        require(l is not None and r is not None,'canonical Patricia branch has an uninitialized side')
        digest=pat.fork_hash(bit,l[1],r[1]);ptr=store(bit,l[0],r[0],digest);stats['directory_forks']+=1
        yield t,ptr,digest


def compute(folder,scratch,epochs,stats,capacity,fanin):
    """Consume birth and leaf change streams sorted by (route,epoch), with bound, already stored terminal payloads."""
    external_sort(final_topology(scratch/'births.bin',stats),scratch/'preorder.bin',TOPO.size,capacity,fanin,stats)
    levels=lifetimes(scratch/'preorder.bin',scratch,stats,capacity,fanin)
    with (folder/'nodes').open('ab') as archive:
        require(archive.tell()%NODE.size==0,'bad initial leaf file');count=archive.tell()//NODE.size
        def store(bit,a,b,h):
            nonlocal count
            archive.write(NODE.pack(bit,a,b,h));stats['archive_bytes_written']+=NODE.size;count+=1;return count
        for depth in levels:
            by_node=groupby(records(scratch/f'routes-{depth}.bin',ROUTE,stats),lambda z:z[0])
            with ExitStack() as handles:
                writers=Fan(handles,scratch,stats,'edge')
                if depth==257:
                    leaves=groupby(records(scratch/'leaves.bin',EDGE,stats),lambda z:z[0])
                    for (k,changes),(v,steps) in zip(leaves,by_node,strict=True):
                        require(k==v,'mismatched terminal route');route(((t,p,h) for _,t,p,h in changes),steps,depth,writers,stats)
                else:
                    bank=Channels(scratch,depth,stats)
                    groups=groupby(records(scratch/f'incoming-{depth}.bin',ROSTER,stats),lambda z:z[1])
                    for (k,edges),(v,steps) in zip(groups,by_node,strict=True):
                        require(k==v,'different canonical Patricia node');sides=[[],[]]
                        for edge in edges:sides[edge[2]].append(edge)
                        stream=combined(depth-1,bank.side(k,0,sides[0]),bank.side(k,1,sides[1]),store,stats)
                        route(stream,steps,depth,writers,stats)
                    bank.done()
    tree=Channels(scratch,0,stats)
    path=scratch/'incoming-0.bin';head=Peek(tree.side(SENTINEL,0,records(path,ROSTER,stats) if path.exists() else ()))
    ptr,digest=0,pat.EMPTY
    with (folder/'roots').open('wb') as out:
        for e in range(epochs+1):
            if head.value is not None and head.value[0]==e:_,ptr,digest=head.take()
            out.write(ROOT.pack(ptr,digest));stats['archive_bytes_written']+=ROOT.size
    require(head.value is None,'native update after last publication');tree.done()
