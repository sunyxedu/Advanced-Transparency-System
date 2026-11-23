"""Compare buffered temporal compilation to chronological batched path copying on the same authentic leaf versions."""

import argparse
from bisect import bisect_left,bisect_right
from collections import OrderedDict,defaultdict
from dataclasses import dataclass
from filecmp import cmp
from itertools import groupby
import json
import os
from pathlib import Path
from shutil import copyfile
from struct import Struct
from tempfile import TemporaryDirectory
from time import perf_counter

from bulk_patricia_source import CUT,PAYLOAD,Reader,item
import bulk_patricia_timelines as spatial
from check_bulk_patricia_source import ROOT
from ct_balance_log import route
import nested_binary_control as typed
from packed_digit_runs import require
import single_posting_merkle as pat


BY_EPOCH=Struct('>Q32sQ32s');HANDLE=Struct('>32sHQ32s')


@dataclass(frozen=True,slots=True)
class Handle:
    key:int
    bit:int
    pointer:int
    digest:bytes

    def encode(self):return HANDLE.pack(self.key.to_bytes(32,'big'),self.bit,self.pointer,self.digest)

    @classmethod
    def at(cls,raw,offset):
        a,b,p,h=HANDLE.unpack_from(raw,offset);return cls(int.from_bytes(a,'big'),b,p,h)


class Pairs:
    """Actual disk branch records; the bounded read cache also retains recently flushed blocks."""
    def __init__(self,path,pages,stats):
        self.file=path.open('w+b',buffering=0);self.pages=pages;self.stats=stats
        self.cache=OrderedDict();self.tail=bytearray();self.next_block=0;self.count=0;self.B=spatial.BLOCK_BYTES

    def remember(self,i,v):
        self.cache[i]=v;self.cache.move_to_end(i)
        if len(self.cache)>self.pages:self.cache.popitem(last=False)

    def flush(self):
        if self.tail:
            data=bytes(self.tail);sent=os.pwrite(self.file.fileno(),data,self.B*self.next_block)
            require(sent==len(data),'truncated comparison branch storage');self.remember(self.next_block,data)
            self.next_block+=1;self.tail.clear();self.stats['branch_block_writes']+=1

    def put(self,left,right):
        data=left.encode()+right.encode();room=self.B-len(self.tail);self.tail.extend(data[:room]);self.count+=1
        if len(self.tail)==self.B:self.flush();self.tail.extend(data[room:])
        return self.count

    def at(self,i):
        if i==self.next_block:return self.tail
        require(0<=i<self.next_block,'unallocated historical comparison block')
        v=self.cache.get(i)
        if v is None:
            v=os.pread(self.file.fileno(),self.B,self.B*i);self.remember(i,v);self.stats['branch_read_misses']+=1
        else:self.cache.move_to_end(i)
        return v

    def children(self,ptr):
        require(1<=ptr<=self.count,'wrong historical branch handle');width=2*HANDLE.size
        block,at=divmod((ptr-1)*width,self.B);v=bytes(self.at(block)[at:at+width]);self.stats['old_branch_lookups']+=1
        if len(v)<width:v+=self.at(block+1)[:width-len(v)]
        return Handle.at(v,0),Handle.at(v,HANDLE.size)


def patch(store,old,keys,values,a,b):
    if a==b:return old
    lo,hi=keys[a],keys[b-1]
    if old is not None:lo,hi=min(lo,old.key),max(hi,old.key)
    if lo==hi and (old is None or old.bit==256):return values[a]
    split=256-(lo^hi).bit_length()
    if old is not None:split=min(split,old.bit)
    at=bisect_left(keys,((lo>>(256-split))<<(256-split))+(1<<(255-split)),a,b)
    left=right=None
    if old is not None:
        if old.bit==split:left,right=store.children(old.pointer)
        elif pat.direction(old.key,split):right=old
        else:left=old
    left=patch(store,left,keys,values,a,at);right=patch(store,right,keys,values,at,b)
    require(left is not None and right is not None,'spurious historical fork')
    return Handle(left.key,split,store.put(left,right),pat.fork_hash(split,left.digest,right.digest))


def by_date(scratch,epochs,output,cache):
    stats=defaultdict(int);start=perf_counter()
    events=(BY_EPOCH.pack(t,k,ptr,h) for k,t,ptr,h in spatial.records(scratch/'leaves.bin',spatial.EDGE,stats))
    spatial.external_sort(events,scratch/'by-epoch',BY_EPOCH.size,1024,8,stats)
    sorted_seconds=perf_counter()-start;old=None;state=PeekGroups(spatial.records(scratch/'by-epoch',BY_EPOCH,stats))
    store=Pairs(output/'chronological-nodes',cache,stats)
    with (output/'chronological-roots').open('wb') as roots:
        for e in range(epochs+1):
            if state.group is not None and state.group[0]==e:
                keys=[];values=[]
                for _,raw,addr,h in state.group[1]:
                    k=int.from_bytes(raw,'big');keys.append(k);values.append(Handle(k,256,addr,h))
                stats['maximum_frame_updates']=max(stats['maximum_frame_updates'],len(keys))
                old=patch(store,old,keys,values,0,len(keys));state.next()
            roots.write(HANDLE.pack(bytes(32),256,0,pat.EMPTY) if old is None else old.encode())
    require(state.group is None,'update past last original head');store.flush();store.file.close()
    stats['directory_forks']=store.count;stats['total_seconds']=perf_counter()-start;stats['date_sort_seconds']=sorted_seconds
    stats['cold_block_transfers']=stats['scan_read_blocks']+stats['scan_write_blocks']+stats['branch_block_writes']+stats['branch_read_misses']+spatial.blocks((output/'chronological-roots').stat().st_size)
    stats['archive_bytes']=(output/'chronological-nodes').stat().st_size+(output/'chronological-roots').stat().st_size
    return dict(stats)


class PeekGroups:
    def __init__(self,records):self.groups=groupby(records,lambda x:x[0]);self.next()
    def next(self):self.group=next(self.groups,None)


def common_inputs(archive,scratch,output,stats):
    with Reader(archive) as reader:
        times=[n for n,h in spatial.records(archive/'raw-cuts',CUT)]
        previous=None
        with (scratch/'births.bin').open('wb') as births,(scratch/'leaves.bin').open('wb') as events,(output/'nodes').open('wb') as nodes:
            for i,(k,entry,ptr) in enumerate(spatial.records(archive/'leaf-data',PAYLOAD),1):
                payload=item(entry);e=bisect_right(times,payload.ref.last);m=pat.leaf(int.from_bytes(k,'big'),typed.head(payload)).digest
                kind,idx,_,h=reader.record('nodes',spatial.NODE,i-1);require(kind==256 and idx==i and h==m,'different common historical terminal')
                if k!=previous:births.write(spatial.BIRTH.pack(k,e));previous=k
                events.write(spatial.EDGE.pack(k,e,i,h));nodes.write(spatial.NODE.pack(256,i,0,h))
        return times


def compare(case,n,caches):
    area=ROOT/(case+str(n));base=area/'archive-native' if (area/'archive-native').exists() else area/'archive'
    refs=[v for _,v in spatial.records(base/'roots',spatial.ROOT)]
    with TemporaryDirectory(dir=area) as td:
        common=Path(td)/'union';common.mkdir();output=Path(td)/'spatial';output.mkdir();costs=defaultdict(int)
        times=common_inputs(base,common,output,costs);old_size=(output/'nodes').stat().st_size
        unshared=Path(td)/'separate-depth-pairs';unshared.mkdir();separate=Path(td)/'separate-output';separate.mkdir()
        for name in ('births.bin','leaves.bin'):os.link(common/name,unshared/name)
        copyfile(output/'nodes',separate/'nodes')
        start=perf_counter();spatial.compute(output,common,len(times)-1,costs,1024,8);spatial_seconds=perf_counter()-start
        require([h for _,h in spatial.records(output/'roots',spatial.ROOT)]==refs,'different independent spatial native roots')
        pair_costs=defaultdict(int);start=perf_counter();spatial.compute(separate,unshared,len(times)-1,pair_costs,1024,8,packed=False)
        pair_costs['total_seconds']=perf_counter()-start
        pair_costs['cold_block_transfers']=pair_costs['scan_read_blocks']+pair_costs['scan_write_blocks']
        require(all(cmp(output/name,separate/name,shallow=False) for name in ('nodes','roots')),'packing changed the native archives')
        trials={}
        for pages in caches:
            dest=Path(td)/str(pages);dest.mkdir()
            metrics=by_date(common,len(times)-1,dest,pages)
            require([v[3] for v in spatial.records(dest/'chronological-roots',HANDLE)]==refs,'chronological batch root mismatch')
            require(metrics['directory_forks']==costs['directory_forks'],'unmatched number of native authenticated joins')
            trials[pages]=metrics
    result=dict(epochs=len(times)-1,block_bytes=spatial.BLOCK_BYTES,common_input='canonical (key,epoch,leaf-digest,immutable payload pointer) sorted by key and time',
               spatial=dict(costs,total_seconds=spatial_seconds,cold_block_transfers=costs['scan_read_blocks']+costs['scan_write_blocks']),
               per_depth_pair_files=pair_costs,chronological=trials,shared_durable_leaf_bytes=old_size)
    (area/'io-comparison.json').write_text(json.dumps(result,indent=2)+'\n');print(case,n,result['spatial']['cold_block_transfers'],{c:m['cold_block_transfers'] for c,m in trials.items()},flush=True)


if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('case');a.add_argument('n',type=int);a.add_argument('--cache-pages',nargs='+',type=int,default=[32,128,512]);p=a.parse_args();compare(p.case,p.n,p.cache_pages)
