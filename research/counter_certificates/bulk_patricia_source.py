"""Normalize the original chronological mapper once and bulk-build immutable native BI directory snapshots."""

from collections import defaultdict
from contextlib import ExitStack
from dataclasses import dataclass
from itertools import groupby,islice
import json
from pathlib import Path
from struct import Struct
from tempfile import TemporaryDirectory

from balance_radix import Head
import bulk_patricia_timelines as timelines
import bulk_bi_issuances as certified
from checkpoint_buffer import compact_ref
from checkpoint_service import State
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import key_bytes
import external_prefix_caps as caps
from linear_belt import Manager
import nested_binary_control as typed
import nested_postings as posts
import nested_terminal as term
from packed_digit_runs import require
from rfc_catalog_query import consistency_path,inclusion_path,verify_consistency
import single_posting_merkle as pat


OCC=Struct('>32sQQ32s')
U64=Struct('>Q');SIZE=Struct('>I');CUT=Struct('>Q32s');HEAD=Struct('>QQ32s')
REF=Struct('>QQQ32s');ITEM=Struct('>QIQQQ32s32s');PAYLOAD=Struct('>32s100sQ')
POST=Struct('>QQQ32sQQ32s');ZERO=bytes(32)


def ref(data):return posts.Ref(*REF.unpack(data))


def item(data):
    num,height,first,last,count,digest,top=ITEM.unpack(data)
    v=term.Item(num,height,posts.Ref(first,last,count,digest),top);v.encode();return v


def normalize(folder,scratch,raw_rows,dates,mapper,stats,batch,source):
    iterator=iter(raw_rows);peaks=[];position=0
    with ExitStack() as stack:
        raw,offsets,merkle,cuts=[stack.enter_context((folder/k).open('wb')) for k in ('raw','offsets','raw-merkle','raw-cuts')]
        forests=stack.enter_context((scratch/'raw-forests.bin').open('wb')) if source else None
        cuts.write(CUT.pack(0,TreeHash.empty));stats['archive_bytes_written']+=CUT.size
        for epoch,end in enumerate(dates,1):
            stats['publications']=epoch
            require(type(end)is int and position<=end<timelines.MAX,'invalid raw publication calendar')
            if source:require(0<end-position<=1<<20,'invalid clock in original source ABI')
            tiles=certified.Tiles(position,end) if source else None
            while position<end:
                group=list(islice(iterator,min(batch,end-position)));require(group,'missing original records')
                applied=mapper(group)
                for row,labels in zip(group,applied,strict=True):
                    require(type(row)is bytes and len(row)<1<<32,'original record too large')
                    offsets.write(U64.pack(raw.tell()));raw.write(SIZE.pack(len(row)));raw.write(row)
                    leaf=TreeHash.leaf(row);h=leaf;merkle.write(h);width=position;height=1
                    end_tile=tiles is not None and position+1==tiles.end;tile=leaf if end_tile and tiles.current==1 else None
                    stats['archive_bytes_written']+=U64.size+SIZE.size+len(row)+32
                    while width&1:
                        h=TreeHash.join(peaks.pop(),h);merkle.write(h);width>>=1;height*=2
                        if end_tile and tiles.current==height:tile=h
                        stats['original_perfect_joins']+=1;stats['archive_bytes_written']+=32
                    peaks.append(h)
                    if end_tile:
                        require(tile is not None,'missing original aligned source tree');tiles.add(tile)
                    for name in labels:
                        require(key_bytes(name),'unacceptable key from original mapper')
                        yield OCC.pack(route(name).to_bytes(32,'big'),epoch,position,leaf)+name
                        stats['mapper_emissions']+=1
                    position+=1
            root=TreeHash.empty
            if peaks:
                root=peaks[-1]
                for prior in reversed(peaks[:-1]):root=TreeHash.join(prior,root);stats['raw_publication_joins']+=1
            cuts.write(CUT.pack(end,root));stats['archive_bytes_written']+=CUT.size
            if forests is not None:forests.write(tiles.root());stats['logical_write_bytes']+=32
        require(next(iterator,None) is None,'original records follow terminal publication')
    stats['original_rows']=position


class HistoryStore:
    empty=None
    def __init__(self,f,stats):self.file,self.stats,self.last=f,stats,0

    def append(self,r,l,rp,value=ZERO):
        self.last+=1;self.file.write(POST.pack(r.first,r.last,r.count,r.root,l,rp,value));self.stats['archive_bytes_written']+=POST.size
        return r,self.last

    def join_posts(self,l,r):return self.append(posts.join(l[0],r[0]),l[1],r[1])

    def join(self,l,r):
        v=term.parent(l[0],r[0]);_,p=self.append(v.ref,l[1],r[1]);self.stats['belt_parent_calls']+=1
        return v,p


def leaf_changes(folder,scratch,stats,source):
    def read_events():
        for raw, in timelines.variable_records(scratch/'events.bin',stats):
            require(len(raw)>OCC.size,'empty keyed occurrence');yield (*OCC.unpack_from(raw),raw[OCC.size:])
    with ExitStack() as stack:
        births,changes=[stack.enter_context((scratch/k).open('wb')) for k in ('births.bin','leaves.bin')]
        groups=stack.enter_context((scratch/'unsorted-groups.bin').open('wb')) if source else None
        nodes,payloads,postfile=[stack.enter_context((folder/k).open('wb')) for k in ('nodes','leaf-data','postings')]
        storage=HistoryStore(postfile,stats);node_id=0
        for key,ks in groupby(read_events(),lambda r:r[0]):
            belt=Manager(storage,False,timelines.MAX);routed=int.from_bytes(key,'big');name=None
            stats['distinct_keys']+=1
            for epoch,group in groupby(ks,lambda r:r[1]):
                if belt.count==0:
                    births.write(timelines.BIRTH.pack(key,epoch));stats['logical_write_bytes']+=timelines.BIRTH.size
                peaks=[];count=0;previous=-1;last_hash=None
                for _,_,p,h,current in group:
                    if name is None:name=current
                    require(current==name,'different original names have one routing digest')
                    if p==previous:
                        require(h==last_hash,'conflicting original hash');continue
                    require(p>previous,'unordered original occurrence');previous=p;last_hash=h
                    entry=storage.append(posts.atom(p,h),0,0,h);posts.carry(count,peaks,entry,storage.join_posts);count+=1
                root=posts.fold(peaks,storage.join_posts);require(root is not None,'empty temporal key group')
                if groups is not None:
                    value=U64.pack(epoch)+name+b'\0'+key+compact_ref(root[0]);groups.write(SIZE.pack(len(value))+value)
                    stats['logical_write_bytes']+=SIZE.size+len(value)
                belt._append_value((term.one(root[0]),root[1]));v,pp=belt.root
                digest=pat.leaf(routed,typed.head(v)).digest;node_id+=1
                payloads.write(PAYLOAD.pack(key,v.encode(),pp));nodes.write(timelines.NODE.pack(256,node_id,0,digest))
                changes.write(timelines.EDGE.pack(key,epoch,node_id,digest));stats['logical_write_bytes']+=timelines.EDGE.size
                stats['archive_bytes_written']+=PAYLOAD.size+timelines.NODE.size;stats['canonical_occurrences']+=count;stats['key_epoch_changes']+=1
        stats['posting_records']=storage.last


def build(folder,raw_rows,dates,mapper,*,batch=128,sort_records=8192,merge_fanin=16,source=None):
    folder=Path(folder);require(not folder.exists() and batch>0,'require an unused destination and a nonempty input batch')
    folder.parent.mkdir(exist_ok=True,parents=True);stats=defaultdict(int)
    with TemporaryDirectory(dir=folder.parent) as stage, TemporaryDirectory(dir=folder.parent) as work:
        root=Path(stage)/'archive';root.mkdir();scratch=Path(work)
        events=normalize(root,scratch,raw_rows,dates,mapper,stats,batch,source)
        timelines.external_sort(events,scratch/'events.bin',None,sort_records,merge_fanin,stats)
        leaf_changes(root,scratch,stats,source)
        stats['scan_write_blocks']+=sum(timelines.blocks((scratch/k).stat().st_size) for k in ('births.bin','leaves.bin'))
        stats['scan_write_blocks']+=sum(timelines.blocks((root/k).stat().st_size) for k in ('nodes','leaf-data','postings','raw','offsets','raw-merkle','raw-cuts'))
        epochs=stats['publications'];timelines.compute(root,scratch,epochs,stats,sort_records,merge_fanin)
        if source:
            stats['scan_write_blocks']+=sum(timelines.blocks((scratch/k).stat().st_size) for k in ('raw-forests.bin','unsorted-groups.bin'))
            certified.finish(root,scratch,epochs,source,stats,sort_records,merge_fanin)
        (root/'metrics.json').write_text(json.dumps(dict(stats),sort_keys=True,indent=2)+'\n')
        root.rename(folder)
    return dict(stats)


@dataclass(slots=True)
class RawCut:
    data:object
    n:int
    file:str='raw-merkle'

    def subroot(self,a,w):
        require(0<=a<a+w<=self.n,'subtree outside original cutoff');height=w.bit_length()-1;unit=1<<height
        require(a%unit==0,'noncanonical original SHA subtree')
        end=a+unit;index=2*(end-1)-(end-1).bit_count()+height
        digest=self.data.field(self.file,32,index)
        return digest if w==unit else TreeHash.join(digest,self.subroot(end,w-unit))


class Reader:
    def __init__(self,folder):
        self.folder=Path(folder);self.files={};self.reads=defaultdict(int)

    def __enter__(self):return self

    def __exit__(self,*_):
        for f in self.files.values():f.close()

    def file(self,key):
        if key not in self.files:self.files[key]=(self.folder/key).open('rb')
        return self.files[key]

    def field(self,key,size,i):
        require(type(i)is int and i>=0,'bad native archive address');f=self.file(key);f.seek(size*i);v=f.read(size)
        require(len(v)==size,'truncated native archive');self.reads[key]+=1;return v

    def record(self,key,form,i):return form.unpack(self.field(key,form.size,i))

    def state(self,e):
        n,h=self.record('raw-cuts',CUT,e);ptr,m=self.record('roots',timelines.ROOT,e);return State(n,h,m),ptr

    def issuance(self,e):
        num=(self.folder/'issuance-vm').stat().st_size//32-1;require(type(e)is int and 0<=e<=num,'invalid original issuance selector')
        state,_=self.state(e);vm=self.field('issuance-vm',32,e)
        return [e,state.encode(),vm,inclusion_path(RawCut(self,num,'issuance-merkle'),e-1) if e else ()]

    def raw(self,p):
        at,=self.record('offsets',U64,p);f=self.file('raw');f.seek(at);prefix=f.read(4);require(len(prefix)==4,'missing original body')
        n,=SIZE.unpack(prefix);v=f.read(n);require(len(v)==n,'truncated original bytes');self.reads['raw']+=1;return v

    def post(self,ptr):
        a,b,n,h,l,r,v=self.record('postings',POST,ptr-1);return posts.Ref(a,b,n,h),l,r,v

    def evidence(self,epoch,pin,key,low,high,latest):
        state,ptr=self.state(epoch);require(0<=low<=high<=pin<=state.size and type(latest)is bool,'bad original indexed interval')
        routed=route(key);siblings=bytearray();entry=[0];pp=0
        while ptr:
            bit,l,r,_=self.record('nodes',timelines.NODE,ptr-1)
            if bit==256:
                k,it,pp=self.record('leaf-data',PAYLOAD,l-1);v=item(it);occupant=int.from_bytes(k,'big')
                if occupant==routed:entry=[2,it]
                else:entry=[1,k,typed.head(v).encode()[1:]];pp=0
                break
            step=pat.direction(routed,bit);ptr,sib=(r,l) if step else (l,r)
            siblings.extend(bytes([bit])+self.record('nodes',timelines.NODE,sib-1)[3])
        changes,raw=self.posting_evidence(pp,low,high,latest)
        path=consistency_path(RawCut(self,state.size),pin)
        return caps.encode([b'BTtime01',entry,bytes(siblings),changes,raw,b''.join(path)])

    def posting_evidence(self,pp,low,high,latest):
        branches=bytearray();raw=[];pending=[self.post(pp)] if pp and low<high else []
        while pending:
            v,l,r,_=pending.pop()
            if v.last<low or v.first>=high:continue
            if v.count==1:raw.append(self.raw(v.first));continue
            left=self.post(l);right=self.post(r);branches.extend(left[0].encode()+right[0].encode())
            if latest:pending.append(right if right[0].first<high else left)
            else:pending.extend((right,left))
        return bytes(branches),raw


def verify(state,pin,raw_root,key,low,high,latest,packet):
    require(type(state)is State and key_bytes(key) and type(latest)is bool and all(type(v)is int for v in (low,high,pin))
            and 0<=low<=high<=pin<=state.size,'bad original held window')
    tag,entry,path,changes,bodies,bridge=caps.decode(packet)
    require(tag==b'BTtime01' and type(bridge)is bytes and len(bridge)%32==0 and type(path)is bytes and len(path)%33==0
            and len(path)<=33*256 and type(changes)is bytes and type(bodies)is list,'bad native time proof')
    verify_consistency(pin,state.size,raw_root,state.raw,tuple(bridge[i:i+32] for i in range(0,len(bridge),32)))
    q=route(key);root=None
    if entry==[0]:occupant=head=None
    elif len(entry)==3 and entry[0]==1:
        require(len(entry[1])==32 and int.from_bytes(entry[1],'big')!=q,'invalid native neighbor')
        occupant=int.from_bytes(entry[1],'big');head=Head(*HEAD.unpack(entry[2]))
    else:
        require(len(entry)==2 and entry[0]==2,'unknown historical terminal');v=item(entry[1]);head=typed.head(v);root=v.ref;occupant=q
        require(root.last<state.size,'posting after held original cutoff')
    sib=tuple((path[i],path[i+1:i+33]) for i in range(0,len(path),33));pat.Path(occupant,head,sib).open(state.mapping,q)
    return posting_read(root,low,high,latest,changes,bodies)


def posting_read(root,low,high,latest,changes,bodies):
    require(type(changes)is bytes and type(bodies)is list,'bad original posting proof bodies')
    pending=[root] if root and low<high else [];at=idx=0;answer=[]
    while pending:
        v=pending.pop()
        if v.last<low or v.first>=high:continue
        if v.count==1:
            require(idx<len(bodies) and type(bodies[idx])is bytes and posts.atom(v.first,TreeHash.leaf(bodies[idx]))==v,'different original record')
            answer.append((v.first,bodies[idx]));idx+=1;continue
        require(at+2*REF.size<=len(changes),'missing original history fork');left=ref(changes[at:at+REF.size]);right=ref(changes[at+REF.size:at+2*REF.size]);at+=2*REF.size
        require(posts.join(left,right)==v,'different native posting fork')
        if latest:pending.append(right if right.first<high else left)
        else:pending.extend((right,left))
    require(at==len(changes) and idx==len(bodies),'unattached historical source material');return tuple(answer)
