"""Bulk-build every original insert-only Patricia version with buffered depth channels and immutable pointers."""

from collections import defaultdict
from contextlib import ExitStack
from dataclasses import dataclass
from heapq import merge
from itertools import groupby
import os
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
RUN=Struct('>HBQQ')
BLOCK_BYTES=8192


def blocks(n):return (n+BLOCK_BYTES-1)//BLOCK_BYTES


def records(path,form,stats=None):
    with path.open('rb') as src:
        if stats is not None:stats['scan_read_blocks']+=blocks(path.stat().st_size)
        while True:
            chunk=src.read(form.size*max(1,BLOCK_BYTES//form.size))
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
        stats['scan_write_blocks']+=blocks(len(blob))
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
            stats['scan_write_blocks']+=blocks(run(stage+1,j).stat().st_size)
            for path in paths:path.unlink()
        count=(count+fanin-1)//fanin;stage+=1
    run(stage,0).replace(dest);stats['sort_merge_passes']+=stage


def variable_records(path,stats):
    with path.open('rb') as file:
        stats['scan_read_blocks']+=blocks(path.stat().st_size)
        while True:
            prefix=file.read(LENGTH.size)
            if not prefix:return
            require(len(prefix)==LENGTH.size,'truncated variable record size');n,=LENGTH.unpack(prefix)
            require(0<n<=2048,'oversized occurrence row');data=file.read(n);require(len(data)==n,'truncated occurrence')
            stats['logical_read_bytes']+=LENGTH.size+n;yield (data,)


class Fan:
    def __init__(self,stack,scratch,stats,prefix):
        self.stack,self.scratch,self.stats,self.prefix=stack,scratch,stats,prefix
        self.files={};self.sizes=defaultdict(int)

    def write(self,key,data):
        if key not in self.files:
            path=self.scratch/(self.prefix+'-'+'-'.join(map(str,key))+'.bin')
            self.files[key]=self.stack.enter_context(path.open('wb'));self.stats['nonempty_output_streams']+=1
        self.files[key].write(data);self.stats['logical_write_bytes']+=len(data)
        old=self.sizes[key];self.sizes[key]+=len(data);self.stats['scan_write_blocks']+=blocks(self.sizes[key])-blocks(old)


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

    def events(self,origin,side):
        return records(self.scratch/f'edge-{origin}-{self.dest}-{side}.bin',EDGE,self.stats)

    def side(self,parent,side,intervals):
        prev=0;previous_source=258
        for dest,key,s,start,stop,origin in intervals:
            require(dest==self.dest and key==parent and s==side and start<stop and
                    (not prev or start==prev) and origin<previous_source,'incorrect historical child sequence')
            prev,previous_source=stop,origin;idx=(origin,side)
            if idx not in self.readers:
                self.readers[idx]=Peek(self.events(origin,side))
            source=self.readers[idx]
            require(source.value is not None and source.value[:2]==(parent,start),'missing first child digest at active edge')
            time=start-1
            while source.value is not None and source.value[0]==parent:
                _,t,ptr,h=source.take();require(time<t<stop,'overlapping child versions');time=t
                yield t,ptr,h
        if prev:require(prev==MAX,'truncated child validity')

    def done(self):require(all(r.value is None for r in self.readers.values()),'unconsumed native history stream')


class PackedInput(Channels):
    """Multiple runs in each shared spool; only run boundary blocks can be shared."""
    def __init__(self,spools,dest):
        super().__init__(spools.scratch,dest,spools.stats)
        self.bounds={};self.files={};self.pinned=[set(),set()];self.cache={};self.fetches=0;self.expected=0
        index=spools.close(spools.dirs,(dest,))
        if index is not None:
            for source,side,lo,hi in records(index,RUN,self.stats):
                require(lo<hi and (source,side) not in self.bounds,'bad historical run directory')
                self.bounds[source,side]=lo,hi
                self.pinned[side].update((lo//BLOCK_BYTES,(hi-1)//BLOCK_BYTES))
        for side in range(2):
            path=spools.close(spools.data,(dest,side))
            if path is not None:
                self.files[side]=path.open('rb',buffering=0);self.expected+=blocks(path.stat().st_size)
        self.stats['peak_pinned_boundary_blocks']=max(self.stats['peak_pinned_boundary_blocks'],sum(map(len,self.pinned)))
        self.stats['peak_incoming_runs']=max(self.stats['peak_incoming_runs'],len(self.bounds))

    def block(self,side,index):
        key=side,index
        if key in self.cache:return self.cache[key]
        v=os.pread(self.files[side].fileno(),BLOCK_BYTES,index*BLOCK_BYTES)
        require(v,'bad packed native event offset');self.fetches+=1
        self.stats['scan_read_blocks']+=1;self.stats['logical_read_bytes']+=len(v)
        if index in self.pinned[side]:self.cache[key]=v
        return v

    def events(self,origin,side):
        pos,stop=self.bounds[origin,side];carry=b''
        while pos<stop:
            index,offset=divmod(pos,BLOCK_BYTES);v=self.block(side,index)
            n=min(stop-pos,len(v)-offset);require(n>0,'truncated chronological channel')
            data=carry+v[offset:offset+n];pos+=n;used=len(data)//EDGE.size*EDGE.size
            yield from EDGE.iter_unpack(memoryview(data)[:used]);carry=data[used:]
        require(not carry,'misaligned packed historical run')

    def done(self):
        super().done()
        require(set(self.bounds)==set(self.readers) and self.fetches==self.expected,
                'packed history was not consumed in exactly one physical read per occupied block')
        self.stats['packed_edge_reads']+=self.fetches
        for f in self.files.values():f.close()


class PackedEdges:
    def __init__(self,context,scratch,stats):
        self.scratch,self.stats=scratch,stats
        self.data=Fan(context,scratch,stats,'packed-data');self.dirs=Fan(context,scratch,stats,'packed-index')
        self.start={}

    def write(self,key,data):
        origin,dest,side=key;group=dest,side
        self.start.setdefault((origin,dest,side),self.data.sizes[group]);self.data.write(group,data)
        self.stats['peak_open_output_files']=max(self.stats['peak_open_output_files'],len(self.data.files)+len(self.dirs.files))

    def finish_depth(self):
        for (origin,dest,side),start in self.start.items():
            self.dirs.write((dest,),RUN.pack(origin,side,start,self.data.sizes[dest,side]))
        self.stats['packed_runs']+=len(self.start);self.start.clear()

    @staticmethod
    def close(group,key):
        f=group.files.pop(key,None)
        if f is None:return None
        path=Path(f.name);f.close();return path


def combined(bit,left,right,store,stats):
    a,b=Peek(left),Peek(right);l=r=None
    while a.value is not None or b.value is not None:
        t=min(a.value[0] if a.value else MAX,b.value[0] if b.value else MAX)
        if a.value is not None and a.value[0]==t:_,*l=a.take()
        if b.value is not None and b.value[0]==t:_,*r=b.take()
        require(l is not None and r is not None,'canonical Patricia branch has an uninitialized side')
        digest=pat.fork_hash(bit,l[1],r[1]);ptr=store(bit,l[0],r[0],digest);stats['directory_forks']+=1
        yield t,ptr,digest


def compute(folder,scratch,epochs,stats,capacity,fanin,*,packed=True):
    """Consume birth and leaf change streams sorted by (route,epoch), with bound, already stored terminal payloads."""
    external_sort(final_topology(scratch/'births.bin',stats),scratch/'preorder.bin',TOPO.size,capacity,fanin,stats)
    levels=lifetimes(scratch/'preorder.bin',scratch,stats,capacity,fanin)
    with ExitStack() as all_files:
        archive=all_files.enter_context((folder/'nodes').open('ab'))
        spools=PackedEdges(all_files,scratch,stats) if packed else None
        require(archive.tell()%NODE.size==0,'bad initial leaf file');count=archive.tell()//NODE.size
        old_bytes=archive.tell()
        def store(bit,a,b,h):
            nonlocal count
            archive.write(NODE.pack(bit,a,b,h));stats['archive_bytes_written']+=NODE.size;count+=1;return count
        for depth in levels:
            by_node=groupby(records(scratch/f'routes-{depth}.bin',ROUTE,stats),lambda z:z[0])
            with ExitStack() as handles:
                writers=spools if packed else Fan(handles,scratch,stats,'edge')
                if depth==257:
                    leaves=groupby(records(scratch/'leaves.bin',EDGE,stats),lambda z:z[0])
                    for (k,changes),(v,steps) in zip(leaves,by_node,strict=True):
                        require(k==v,'mismatched terminal route');route(((t,p,h) for _,t,p,h in changes),steps,depth,writers,stats)
                else:
                    bank=PackedInput(spools,depth) if packed else Channels(scratch,depth,stats)
                    groups=groupby(records(scratch/f'incoming-{depth}.bin',ROSTER,stats),lambda z:z[1])
                    for (k,edges),(v,steps) in zip(groups,by_node,strict=True):
                        require(k==v,'different canonical Patricia node');sides=[[],[]]
                        for edge in edges:sides[edge[2]].append(edge)
                        stream=combined(depth-1,bank.side(k,0,sides[0]),bank.side(k,1,sides[1]),store,stats)
                        route(stream,steps,depth,writers,stats)
                    bank.done()
                if packed:spools.finish_depth()
        tree=PackedInput(spools,0) if packed else Channels(scratch,0,stats)
        path=scratch/'incoming-0.bin';head=Peek(tree.side(SENTINEL,0,records(path,ROSTER,stats) if path.exists() else ()))
        ptr,digest=0,pat.EMPTY
        with (folder/'roots').open('wb') as out:
            for e in range(epochs+1):
                if head.value is not None and head.value[0]==e:_,ptr,digest=head.take()
                out.write(ROOT.pack(ptr,digest));stats['archive_bytes_written']+=ROOT.size
        require(head.value is None,'native update after last publication');tree.done()
        if packed:require(not spools.data.files and not spools.dirs.files and not spools.start,'unconsumed historical output channel')
    stats['scan_write_blocks']+=blocks((folder/'nodes').stat().st_size)-blocks(old_bytes)
    stats['scan_write_blocks']+=blocks((folder/'roots').stat().st_size)
