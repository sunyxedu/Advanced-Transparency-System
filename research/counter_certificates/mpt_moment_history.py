"""Retrospective checkpoints and bounded edits to genuine, rank-indexed VIndex moment banks."""

from collections import Counter,deque
from dataclasses import dataclass
from pathlib import Path
from struct import Struct
import os
import zstandard

from compact_manifest_projection import natural
from ct_semantic_index import varint
from monotone_graph import Reader
from native_sibling_syndromes import moments,xor
from packed_digit_runs import require


MAGIC=b'VImomH02';HEAD=Struct('>8s32sQQQQQQQB');SERIES=Struct('>QQ');WORD=32;ZERO=bytes(WORD)


def width(v):return max(1,(v.bit_length()+7)//8)


def uint(v,w):return v.to_bytes(w,'little')


def num(v):return int.from_bytes(v,'little')


@dataclass(frozen=True)
class Event:
    date:int
    lanes:int
    full:bytes
    delta:bytes|None
    changes:int


def edits(old,new):
    # Coordinates are positions in the snapshot level, *not* immutable native
    # node IDs. Deletions revert to zero; insertions change old coordinates.
    coords=[];diff=[]
    for i in range(max(len(old),len(new))):
        a=old[i] if i<len(old) else ZERO;b=new[i] if i<len(new) else ZERO
        if a!=b:coords.append(i);diff.append(xor(a,b))
    return coords,diff


def encode_edit(coords,words):
    data=bytearray(varint(2*len(coords)+1));last=-1
    for i,v in zip(coords,words,strict=True):
        require(last<i<65536 and len(v)==WORD and v!=ZERO,'invalid changed moment coordinate')
        data.extend(varint(i-last-1));data.extend(v);last=i
    return bytes(data)


class Timeline:
    def __init__(self):
        self.events=[];self.vector=();self.bank=();self.stats=Counter();self.last_date=-1

    def append(self,date,vector,lanes,*,reference=None):
        require(type(date) is int and date>self.last_date,'nonchronological layer update')
        require(0<=lanes<=65536 and (not lanes or len(vector)<=65536),'unsupported GF(2^16) snapshot layer')
        vector=tuple(vector);require(all(type(v) is bytes and len(v)==WORD for v in vector),'incorrect native vector words')
        old=self.vector;previous=self.bank;coords,diff=edits(old,vector)
        costs=Counter(actual_rank_coordinate_changes=len(coords),coordinate_comparisons=max(len(old),len(vector)))
        changed_width=len(previous)!=lanes
        if changed_width:costs['width_changes']+=1
        if not lanes:current=()
        elif not changed_width and len(coords)<len(vector):
            if not coords:current=previous
            else:
                adjust=moments(coords,diff,lanes)
                current=tuple(xor(a,b) for a,b in zip(previous,adjust,strict=True))
                costs['update_field_vector_terms']+=lanes*len(diff)
        else:
            current=tuple(moments(range(len(vector)),vector,lanes))
            costs['rebuild_field_vector_terms']+=lanes*len(vector)
        if reference is not None:require(current==tuple(reference),'new compilation changed an original bank word')
        if current!=previous:
            full=varint(2*lanes)+b''.join(current);delta=None
            if not changed_width and coords and WORD*len(coords)<len(full):
                candidate=encode_edit(coords,diff)
                if len(candidate)<len(full):delta=candidate
            self.events.append(Event(date,lanes,full,delta,len(coords)))
        elif coords:costs['unchanged_bank_with_actual_edits']+=1
        self.vector=vector;self.bank=current;self.last_date=date;self.stats.update(costs)


def segment_plan(segment,factor):
    """Choose the exact least record bytes given the maximum number of edits after the last snapshot."""
    if not segment:return set()
    n=len(segment);budget=factor*segment[0].lanes;weights=[0]*(n+1);costs=[0]*(n+1)
    for i,e in enumerate(segment):
        require(e.lanes==segment[0].lanes,'mixed dimensions in an edit segment')
        weights[i+1]=weights[i]+(e.changes if e.delta is not None else budget+1)
        costs[i+1]=costs[i]+(len(e.delta) if e.delta is not None else 0)
    paid=[0]*(n+1);parent=[-1]*(n+1);paid[0]=len(segment[0].full);queue=deque()
    for i in range(1,n+1):
        k=i-1;value=paid[k]-costs[k+1]
        while queue and queue[-1][1]>=value:queue.pop()
        queue.append((k,value))
        while weights[i]-weights[queue[0][0]+1]>budget:queue.popleft()
        parent[i],best=queue[0];paid[i]=costs[i]+best+(len(segment[i].full) if i<n else 0)
    snapshots=set();i=parent[n]
    while i>=0:snapshots.add(i);i=parent[i]
    return snapshots


def series(events,factor,epochs):
    if not events:return b'',Counter()
    require(0<=events[0].date and events[-1].date<epochs,'event outside issued calendar')
    selected=set();first=0
    while first<len(events):
        last=first+1
        while last<len(events) and events[last].lanes==events[first].lanes:last+=1
        selected.update(first+i for i in segment_plan(events[first:last],factor));first=last
    chunks=[];offsets=[];base=[];total=0;snapshot=0;stats=Counter()
    for i,e in enumerate(events):
        if i in selected:snapshot=i;row=e.full;stats['snapshots']+=1;stats['snapshot_words']+=e.lanes
        else:row=e.delta;require(row is not None,'missing optimized edit');stats['sparse_events']+=1;stats['stored_edit_words']+=e.changes
        offsets.append(total);base.append(snapshot);chunks.append(row);total+=len(row)
    ew=width(epochs-1);ow=width(total);bw=width(max(0,len(events)-1));directory=bytearray()
    for i,e in enumerate(events):directory.extend(uint(e.date,ew)+uint(offsets[i],ow)+uint(base[i],bw))
    stats.update(record_bytes=total,index_bytes=len(directory),events=len(events))
    return SERIES.pack(len(events),total)+bytes(directory)+b''.join(chunks),stats



def blocked_series(events,factor,epochs):
    """Optimally partition equal-width complete banks for bounded independent decompression."""
    if not events:return b'',Counter()
    n=len(events);limit=factor+1;compress=zstandard.ZstdCompressor(level=9)
    def block(a,b):
        lanes=events[a].lanes;plain=b''.join(e.full[len(varint(2*lanes)):] for e in events[a:b]);z=compress.compress(plain)
        if len(z)<len(plain):tag=2*lanes+1;body=z
        else:tag=2*lanes;body=plain
        return varint(tag)+varint(b-a)+varint(len(body))+body
    cost=[0]*(n+1);prev=[-1]*(n+1)
    for end in range(1,n+1):
        best=None
        for a in reversed(range(max(0,end-limit),end)):
            if events[a].lanes!=events[end-1].lanes:break
            length=cost[a]+len(block(a,end))
            if best is None or length<best:best=length;prev[end]=a
        cost[end]=best
    groups=[];b=n
    while b:
        a=prev[b];groups.append((a,b));b=a
    ew=width(epochs-1);ow=width(cost[n]);bw=width(n-1);directory=bytearray();payload=bytearray();stats=Counter()
    for a,b in reversed(groups):
        part=block(a,b)
        for e in events[a:b]:directory.extend(uint(e.date,ew)+uint(len(payload),ow)+uint(a,bw))
        payload.extend(part);stats['full_blocks']+=1;stats['included_full_words']+=(b-a)*events[a].lanes
    require(len(payload)==cost[n] and n<1<<63,'incorrect complete-block payload')
    stats.update(index_bytes=len(directory),record_bytes=len(payload),events=n)
    return SERIES.pack(n|(1<<63),len(payload))+bytes(directory)+bytes(payload),stats

def bitmask(ids,total):
    field=width(total);block=64*field;ids=set(ids);seen=0;data=bytearray()
    for base in range(0,total,block):
        v=0
        for p in range(base,min(base+block,total)):
            if p in ids:v|=1<<(p-base)
        data.extend(uint(seen,field)+uint(v,block//8));seen+=v.bit_count()
    return bytes(data)


def build(timelines,heights,eligible,total,hash_at,factor,*,arm='hybrid',identity=ZERO,maximum=0,mandatory_literal=()):
    """Construct the complete navigable file. `eligible[h]` contains actual proper native version IDs."""
    require(arm in ('hybrid','moments','literal','full','blocks','all') and factor>=0 and heights and type(identity) is bytes and len(identity)==32 and maximum>=0,'unknown archival policy')
    H=max(heights);E=len(heights);require(len(timelines)==len(eligible)==H,'incorrect level count')
    mandatory={h-1 for h in mandatory_literal};require(all(0<=h<H for h in mandatory),'invalid mandatory literal height')
    series_data=[];stats=[]
    for t in timelines:
        w,info=series(t.events,0 if arm=='full' else factor,E)
        if arm in ('blocks','all'):
            candidate,alternate=blocked_series(t.events,factor,E)
            if arm=='blocks' or len(candidate)<len(w):w,info=candidate,alternate
        series_data.append(w);stats.append(info)
    seen=set()
    for layer in eligible:
        require(seen.isdisjoint(layer),'native immutable version occurs at two different heights');seen.update(layer)
    iw=width(max(0,total-1));mask_bytes=((total+64*width(total)-1)//(64*width(total)))*(9*width(total));flat=tuple(range(H))
    def choice(mode):
        # 0 all-moments, 1 sorted absolute original IDs, 2 one shared mask.
        fee=WORD+(iw if mode==1 else 0)
        if arm=='literal':literal=flat
        else:literal=tuple(i for i,v in enumerate(eligible) if mode and (i in mandatory or fee*len(v)<len(series_data[i])))
        if mode and not any(eligible[i] for i in literal):mode=0
        size=sum((fee*len(eligible[i]) if i in literal else len(series_data[i])) for i in flat)+(mask_bytes if mode==2 else 0)
        return size,mode,literal
    if arm in ('moments','full','blocks'):_,mode,literal=choice(0)
    else:_,mode,literal=min((choice(i) for i in ((1,2) if arm=='literal' or mandatory else (0,1,2))),key=lambda v:v[0])
    literal=set(literal);ids=sorted(j for i in literal for j in eligible[i]);parts=[];offsets=[0]
    for i in flat:
        if i not in literal:parts.append(series_data[i]);offsets.append(offsets[-1]+len(series_data[i]))
        else:offsets.append(offsets[-1])
    values=[hash_at(i) for i in ids];require(all(type(v) is bytes and len(v)==WORD for v in values),'invalid original literal word')
    words=b''.join(values);lookup=b'' if not mode else b''.join(uint(i,iw) for i in ids) if mode==1 else bitmask(ids,total)
    types=bytearray((H+7)//8)
    for i in literal:types[i//8]|=1<<(i%8)
    first=HEAD.size+E*width(H)+len(types);ow=1
    # Use a single offset-width tariff across per-height choices. This keeps
    # the fixed-width directory price independent of which payloads win.
    ceiling=sum(map(len,series_data))
    while first+(H+1)*ow+ceiling>=1<<(8*ow):ow+=1
    first+=(H+1)*ow
    out=b''.join((HEAD.pack(MAGIC,identity,E,H,total,factor,mode,len(ids),maximum,ow),b''.join(uint(h,width(H)) for h in heights),types,
                  b''.join(uint(first+a,ow) for a in offsets),*parts,lookup,words))
    data=dict(file_bytes=len(out),literal_levels=[i+1 for i in sorted(literal)],literal_words=len(ids),literal_lookup_bytes=len(lookup),
              literal_locator=('none','sorted_ids','rank_bitmap')[mode],series_bytes=sum(map(len,parts)),header_bytes=first,moments=Counter())
    for i,info in enumerate(stats):
        if i not in literal:data['moments'].update(info)
    require(len(out)==first+data['series_bytes']+len(lookup)+len(words),'incorrect complete physical length')
    return out,data


class Archive:
    def __init__(self,path):
        self.file=Path(path).open('rb',buffering=0);self.fd=self.file.fileno();self.file_size=os.fstat(self.fd).st_size;self.stats=Counter()
        try:self._load()
        except BaseException:
            self.file.close();raise

    def _load(self):
        header=self.read(0,HEAD.size,'index')
        magic,self.identity,self.epochs,self.H,self.vertices,self.factor,self.mode,self.N,self.maximum,ow=HEAD.unpack(header)
        require(magic==MAGIC and self.epochs>0 and self.mode in (0,1,2),'wrong moment-history archive')
        self.hw=width(self.H);p=HEAD.size+self.epochs*self.hw;flags=self.read(p,(self.H+7)//8,'index');p+=len(flags)
        self.literal_at=tuple((flags[i//8]>>(i%8))&1 for i in range(self.H))
        self.ew=width(self.epochs-1);self.iw=width(max(0,self.vertices-1));self.mw=width(self.vertices);self.block=64*self.mw
        loc=self.N*self.iw if self.mode==1 else (self.vertices+self.block-1)//self.block*9*self.mw if self.mode==2 else 0
        end=os.fstat(self.fd).st_size-loc-WORD*self.N;require(end>=p and 1<=ow<=8,'bad literal section length or address width')
        addr=self.read(p,ow*(self.H+1),'index');self.offsets=[num(addr[i:i+ow]) for i in range(0,len(addr),ow)]
        require(self.offsets[0]==p+len(addr) and self.offsets[-1]==end and all(a<=b for a,b in zip(self.offsets,self.offsets[1:])),'invalid historical section positions')
        self.labels=end+loc

    def __enter__(self):return self
    def __exit__(self,*exc):self.close()
    def close(self):self.file.close()
    @property
    def read_stats(self):return self.stats
    def reset_stats(self):self.stats.clear()
    def read(self,offset,n,kind):
        require(0<=offset<=offset+n<=self.file_size,'read outside registered moment archive')
        v=os.pread(self.fd,n,offset);require(len(v)==n,'truncated moment-history file');self.stats[kind+'_reads']+=1;self.stats[kind+'_bytes']+=n;return v

    def coded(self,h):return 1<=h<=self.H and not self.literal_at[h-1]

    def level(self,e,h):
        require(0<=e<self.epochs and 1<=h<=self.H,'unknown historic layer');i=h-1
        if self.literal_at[i]:return ()
        p=self.offsets[i]
        if p==self.offsets[i+1]:return ()
        tag,total=SERIES.unpack(self.read(p,SERIES.size,'index'));blocked=bool(tag>>63);count=tag&((1<<63)-1)
        ow=width(total);bw=width(max(0,count-1));stride=self.ew+ow+bw;start=p+SERIES.size;payload=start+count*stride
        require(payload+total==self.offsets[i+1],'wrong layer length')
        def entry(j):return self.read(start+j*stride,stride,'index')
        lo=0;hi=count
        while lo<hi:
            m=(lo+hi)//2;row=entry(m)
            if num(row[:self.ew])<=e:lo=m+1
            else:hi=m
        if not lo:return ()
        last=lo-1;row=entry(last);base=num(row[self.ew+ow:]);require(base<=last,'misdirected reconstruction anchor')
        if blocked:
            offset=num(row[self.ew:self.ew+ow]);require(offset<total,'invalid complete-block position')
            head=Reader(self.read(payload+offset,min(30,total-offset),'index'));tag=natural(head);r,codec=divmod(tag,2);group=natural(head);stored=natural(head)
            require(r<=65536 and 1<=group<=self.factor+1 and last-base<group and stored<=r*group*WORD and offset+head.at+stored<=total,'invalid bounded complete block')
            packed=self.read(payload+offset+head.at,stored,'payload')
            values=zstandard.ZstdDecompressor().decompress(packed,max_output_size=max(1,r*group*WORD)) if codec else packed
            require(len(values)==group*r*WORD,'lossy complete layer block');at=(last-base)*r*WORD
            self.stats['complete_block_decoded_words']+=group*r;self.stats['decoded_layers']+=1
            return tuple(values[j:j+WORD] for j in range(at,at+r*WORD,WORD))
        a=num(entry(base)[self.ew:self.ew+ow]);z=num(entry(lo)[self.ew:self.ew+ow]) if lo<count else total
        require(a<z<=total,'invalid old snapshot slice')
        first_tag=natural(Reader(self.read(payload+a,min(3,z-a),'index')))
        require(not first_tag&1 and first_tag//2<=65536,'invalid historical moment width');r=first_tag//2
        require(z-a<=3+WORD*r+(WORD+6)*self.factor*r,'historic read exceeds sparse-replay budget')
        stream=Reader(self.read(payload+a,z-a,'payload'));tag=natural(stream);require(tag==first_tag,'inconsistent archive read')
        bank=tuple(stream.take(32) for _ in range(r));deltas={};used=0
        for j in range(base+1,last+1):
            tag=natural(stream);d=tag//2;require(tag&1 and 0<d<=65536 and used+d<=self.factor*r,'old sparse-replay limit exceeded')
            used+=d;pos=-1
            for _ in range(d):
                pos+=natural(stream)+1;require(pos<65536,'invalid GF(2^16) coordinate');v=stream.take(32)
                require(v!=ZERO,'empty stored difference');current=xor(deltas.get(pos,ZERO),v)
                if current==ZERO:deltas.pop(pos,None)
                else:deltas[pos]=current
        stream.done();self.stats['decoded_layers']+=1;self.stats['decoded_delta_words']+=used;self.stats['combined_delta_words']+=len(deltas)
        self.stats['max_delta_words_per_layer']=max(self.stats['max_delta_words_per_layer'],used)
        if deltas:
            diff=moments(tuple(deltas),tuple(deltas.values()),r);bank=tuple(xor(a,b) for a,b in zip(bank,diff,strict=True));self.stats['field_vector_terms']+=len(deltas)*r
        return bank

    def selector(self):
        flags=bytearray((self.H+7)//8)
        for i,lit in enumerate(self.literal_at):
            if lit:flags[i//8]|=1<<(i%8)
        return b'MXH1'+varint(self.maximum)+varint(self.H)+flags

    def requested(self,e):
        require(0<=e<self.epochs,'invalid old proof date')
        n=num(self.read(HEAD.size+e*self.hw,self.hw,'index'));require(n<=self.H,'invalid registered height')
        return QueryLayers(self,e,n)

    def bank(self,e):
        require(0<=e<self.epochs,'invalid native epoch');levels=num(self.read(HEAD.size+e*self.hw,self.hw,'index'));require(levels<=self.H,'invalid native height')
        return [self.level(e,h) for h in range(1,levels+1)]

    def literal(self,version):
        if not self.mode or not 0<=version<self.vertices:return None
        if self.mode==1:
            lo=0;hi=self.N;p=self.offsets[-1]
            while lo<hi:
                m=(lo+hi)//2;v=num(self.read(p+m*self.iw,self.iw,'literal_index'))
                if v<version:lo=m+1
                else:hi=m
            if lo>=self.N or num(self.read(p+lo*self.iw,self.iw,'literal_index'))!=version:return None
            rank=lo
        else:
            b,j=divmod(version,self.block);n=self.mw;blob=self.read(self.offsets[-1]+b*9*n,9*n,'literal_index');bits=num(blob[n:])
            if not bits>>j&1:return None
            rank=num(blob[:n])+(bits&((1<<j)-1)).bit_count()
        require(rank<self.N,'bad native digest offset');return self.read(self.labels+32*rank,32,'literal_hash')


class QueryLayers:
    """Read only heights that the H-indexed proof actually needs at the named date."""
    def __init__(self,archive,epoch,count):self.archive=archive;self.epoch=epoch;self.count=count;self.seen={}
    def __len__(self):return self.count
    def __getitem__(self,i):
        require(0<=i<self.count,'unknown old proof layer')
        if i not in self.seen:self.seen[i]=self.archive.level(self.epoch,i+1) if self.archive.coded(i+1) else None
        return self.seen[i]


def selector_widths(packet):
    src=Reader(packet);require(src.take(4)==b'MXH1','incorrect native projection policy');maximum=natural(src);n=natural(src)
    require(n<=8192,'invalid native height selector');flags=src.take((n+7)//8);src.done()
    require(not n%8 or flags[-1]>>(n%8)==0,'noncanonical layer flags')
    return [None if flags[i//8]>>(i%8)&1 else maximum for i in range(n)]
