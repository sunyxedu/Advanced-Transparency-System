"""Price complete old-head transitions on original independently replayed Go and CT release calendars."""

import argparse
from collections import defaultdict
from hashlib import sha256
import json
import os
from pathlib import Path
from random import Random
from statistics import median
from time import process_time_ns

import zstandard

import backward_radix_batch_transition as joint
import backward_radix_frame as sequential
import backward_radix_frame_wire as hint_wire
from bench_incidence_directory import source_batches
from check_catalog_splice_source import collect
from check_matched_vindex_pages import save_report
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode
from grouped_incidence_avl import GENESIS as AVL0
from grouped_incidence_neighbors import epoch as ordered
import incidence_directory as banks
from length_hidden_append import make as posting_shape
from live_vindex_release import LiveVIndex
from native_index_transition import transition
from optimal_posting_guards import make as guarded
from packed_digit_runs import require
from posting_append_controls import count_proof,position_proofs
from rank_page_cover import Directory
from vindex_batch_map import Prepared
from vindex_external_audit import VALUE
from vindex_history import leaf


OUT=Path('tmp/backward-radix-updates-2026-11-25')
PINS=Path('tmp/backward-radix-comparison-2026-11-25')
ZIP=zstandard.ZstdCompressor(level=3)
UNZIP=zstandard.ZstdDecompressor()
MODES=('radix-sequential','radix-shared','vindex','frequency','avl')


def wrap(packet):
    return min((b'N'+packet,b'Z'+ZIP.compress(packet)),key=len)


def unwrap(packet):
    if packet[:1]==b'N':return packet[1:]
    require(packet[:1]==b'Z','unknown update compression')
    return UNZIP.decompress(packet[1:])


class Stock:
    def __init__(self):
        self.map=LiveVIndex()
        self.posts={}
        self.memo={}

    def node(self,i):
        test,a,b=self.map.fetch(i)
        return i,test,a,b if test is not None else b[-32:]

    def append(self,start,groups):
        changes=[]
        proofs=[]
        tickets={}
        old_count=len(self.map.tickets)
        for k,ps in groups.items():
            if k not in self.posts:self.posts[k]=Directory(TreeHash,True),[]
            tree,positions=self.posts[k]
            n=tree.count
            if n:
                cut=tree.at(n)
                candidates=[posting_shape(cut,positions,len(ps)),count_proof(cut,positions),
                            guarded(cut,positions,len(ps),counted=True),guarded(cut,positions,len(ps))]
                if n<=8*min(map(len,candidates)):
                    candidates.extend(position_proofs(cut,positions,0,start))
                proofs.append(min(candidates,key=len))
            else:proofs.append(b'')
            old=tree.root() if n else None
            positions.extend(ps)
            for p in ps:tree.append_leaf(leaf(p))
            fresh=tree.root()
            changes.append((k,old,fresh))
            tickets[k]=VALUE.pack(0,0,tree.count,fresh)
        self.root=self.map.root if self.map.top is not None else None
        if changes and self.root:
            prep=Prepared(self,self.memo)
            cut=prep.prove(changes)
            left=old_count-sum(prev is not None for _,prev,_ in changes)
            if 8+34*left<=len(cut):
                cut=min((cut,prep.whole(changes)),key=len)
        else:cut=b''
        return self.map.publish(tickets),encode([proofs,cut])


def genesis(mode):
    if mode.startswith('radix'):
        head=sequential.Publisher().writer.last
        return head.seq,head.slots,head.root
    if mode=='avl':return AVL0
    if mode=='frequency':return banks.GENESIS
    return LiveVIndex().root


def verify(mode,old,start,end,groups,frame,packet):
    if mode.startswith('radix'):
        hints,cut=decode(packet)
        p=hint_wire.unpack(groups,hints),cut
        return (joint.verify if mode=='radix-shared' else sequential.verify_frame)(*old,start,end,groups,1,p)
    if mode=='avl':return ordered(old,frame,wire=packet)[0]
    if mode=='frequency':return banks.check_update(old,frame,mode,packet)[0]
    p,c=decode(packet)
    return transition(old,0,start,end,groups,p,c)


def records(case):
    rows,raw,dates,_,labels,policy,auth=collect(case)
    frames=source_batches(rows,labels,dates)
    pins=decode((PINS/case/f'compile-{len(dates)}.scopes').read_bytes())
    require(len(pins)==len(dates) and all(s[0]==end and s[1]==raw.at(end).root for s,end in zip(pins,dates)),
            'source replay and authenticated external raw scopes disagree')
    return dates,frames,pins,dict(policy=policy.hex(),external=auth,raw_records=len(rows),
                                  occurrences=sum(len(v) for f in frames for _,v in f))


def same(mode,pin,golden):
    if mode.startswith('radix'):return (pin[0],pin[-1])==(golden[2],golden[3])
    if mode=='vindex':return pin==golden[5]
    return list(pin.fields())==golden[7 if mode=='avl' else 6]


def cost(mode,dates,frames,pins,issue,folder,*,save=False):
    old=genesis(mode)
    writer=None
    tree=None
    if issue:
        if mode.startswith('radix'):writer=sequential.Publisher()
        if mode=='vindex':writer=Stock()
        if mode=='frequency':writer=banks.Publisher(mode)
        packed=[]
    else:packed=decode((folder/(mode+'.frames')).read_bytes())
    counts=[]
    start=0
    for i,(end,frame,gold) in enumerate(zip(dates,frames,pins,strict=True)):
        groups={k:[p for p,_ in v] for k,v in frame}
        at=process_time_ns()
        if issue:
            if mode.startswith('radix'):
                head,packet=(joint.publish(writer,end,groups) if mode=='radix-shared' else
                             writer.certified_frame(end,groups))
                new=head.seq,head.slots,head.root
                wire=encode([hint_wire.pack(groups,packet[0]),packet[1]])
            elif mode=='vindex':
                new,wire=writer.append(start,groups)
            elif mode=='avl':
                new,tree,wire,_=ordered(old,frame,old=tree,stage=i+1)
            else:
                snap,wire,_=writer.append(frame)
                new=snap.pin
            service=process_time_ns()-at
            data=wrap(wire)
            packed.append(data)
        else:
            data=packed[i]
            wire=unwrap(data)
            new=verify(mode,old,start,end,groups,frame,wire)
            service=process_time_ns()-at
        total=process_time_ns()-at
        require(same(mode,new,gold),'wrong original or authorized derived issuing root')
        counts.append((len(data),len(wire),total,service))
        old,start=new,end
    if issue and save:(folder/(mode+'.frames')).write_bytes(encode(packed))
    return dict(bytes=sum(r[0] for r in counts),plain_bytes=sum(r[1] for r in counts),
                cpu_s=sum(r[2] for r in counts)/1e9,precompression_cpu_s=sum(r[3] for r in counts)/1e9,
                max_ms=max(r[2] for r in counts)/1e6,frame_bytes=[r[0] for r in counts])


def run(case,role,core,repeats,modes):
    os.sched_setaffinity(0,{core})
    dates,frames,pins,common=records(case)
    folder=OUT/case
    folder.mkdir(parents=True,exist_ok=True)
    rng=Random(201257)
    rows=defaultdict(list)
    for r in range(repeats):
        order=list(modes)
        rng.shuffle(order)
        for mode in order:
            res=cost(mode,dates,frames,pins,role=='issue',folder,save=(r==0))
            print(case,role,r,mode,res['bytes'],round(res['cpu_s'],3),flush=True)
            rows[mode].append(res)
            brief={k:{field:median(record[field] for record in values) for field in ('bytes','plain_bytes','cpu_s',
                                                                                   'precompression_cpu_s','max_ms')}
                   for k,values in rows.items()}
            paths=[folder/(k+'.frames') for k in rows]
            digest={p.name:sha256(p.read_bytes()).hexdigest() for p in paths}
            save_report(folder/(role+'.json'),dict(case=case,role=role,trials=repeats,core=core,epochs=len(frames),
                        original=common,medians=brief,samples=dict(rows),independent_frame_files=digest))


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('case')
    cli.add_argument('role',choices=['issue','audit'])
    cli.add_argument('--core',type=int,required=True)
    cli.add_argument('--trials',type=int,default=1)
    cli.add_argument('--modes',nargs='+',choices=MODES,default=MODES)
    a=cli.parse_args()
    run(a.case,a.role,a.core,a.trials,a.modes)
