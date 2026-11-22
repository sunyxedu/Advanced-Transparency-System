"""Complete original raw-coordinate windows using arbitrary covered chain segments and shared chronological facts."""

from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass
from struct import pack

from compact_manifest_projection import natural
from compact_snapshot_hash import put_points,get_points
from ct_cold_disclosure import TreeHash,visit
from ct_semantic_index import varint
from monotone_graph import Reader
from packed_digit_runs import require
from rank_envelope_batch import Windows
from rank_page_cover import split_size
from single_successor_index import K0,check_multi,check_point,ke,key_step,scope,successor,terminal
from vindex_history import digest,uint


TAG=b'SCreply1'
COMPACT=b'SCreply2'


def width(n,d,size):return max(1,(max(n+1,d+2,size+1).bit_length()+7)//8)


def key_code(k,names):
    if k is None:return b'\0'
    j=bisect_left(names,k)
    return b'\1'+varint(j) if j<len(names) and names[j]==k else b'\2'+ke(k)


def key_read(r,names):
    mode=r.number(1)
    if mode==0:return None
    if mode==1:
        j=natural(r);require(j<len(names),'unknown requested route');return names[j]
    require(mode==2,'invalid terminal-route reference')
    k=r.number(32);require(k not in names,'noncanonical known terminal route');return k


def selected(ps,queries):
    needed=set()
    for lo,hi,last in queries:
        a,b=bisect_left(ps,lo),bisect_left(ps,hi)
        needed.update(ps[max(a,b-1) if last else a:b])
    return sorted(needed)


def frontier(n,points):
    ids=sorted(points);out=[]
    if ids:
        require(0<=ids[0]<=ids[-1]<n,'point outside original source table')
        visit(n,[(i,i+1) for i in ids],lambda a,w:out.append((a,w)),lambda i:None,lambda a,b:None)
    return out


def packed(fields,compact):
    return (COMPACT if compact else TAG)+b''.join(pack('>Q',len(x))+x for x in fields)


def unpack(packet):
    r=Reader(packet);tag=r.take(8)
    require(tag in (TAG,COMPACT),'unknown shared rolling source')
    source=[r.take(r.number(8)) for _ in range(8)]
    r.done();return tag==COMPACT,source


@dataclass
class Instance:
    index:object
    queries:dict
    size:int
    known:dict

    def __post_init__(self):
        self.names=sorted(k for k,qs in self.queries.items() if any(lo<hi for lo,hi,_ in qs))
        self.w=width(len(self.index.rows),len(self.index.names),self.size)
        self.wanted={}
        self.mandatory={}
        self.absence={}
        output=set()
        for k in self.names:
            ps=self.index.by_key.get(k,())
            pts=selected(ps,self.queries[k])
            self.wanted[k]=pts;output.update(pts)
            if not ps:
                j=bisect_left(self.index.names,k)
                previous=self.index.names[j-1] if j else None
                self.absence[k]=previous
                continue
            demand=scope(self.queries[k],pts)
            bands=[]
            for lo,hi in zip(demand.starts,demand.ends):
                a,b=bisect_left(ps,lo),bisect_left(ps,hi)
                if bands and a<=bands[-1][1]:
                    bands[-1]=(bands[-1][0],max(b,bands[-1][1]))
                else:bands.append((a,b))
            self.mandatory[k]=bands
        self.output=output

    def gap_row_cost(self,prev):
        return (2*self.w+len(key_code(prev,self.names))+len(key_code(self.index.next[prev],self.names))
                +32*(prev is not None))


def make(instance,plan,records,*,compact=False,hash_price=0,outside=None):
    a=instance.index;names=instance.names;w=instance.w
    word=lambda x:x.to_bytes(w,'big')
    meta=bytearray();positions=bytearray();allps=set();available={}
    occ,term=set(),set();finished=set()
    keys=sorted(instance.mandatory)
    counts=dict(starts=0,seeds=0,edges=0,auxiliary=0,derived_frontiers=0,derived_points=0)
    for k in names:
        spans=plan.get(k,())
        meta+=word(len(spans));ps=a.by_key.get(k,())
        loc=[]
        for l,r in spans:
            require(0<=l<=r<=len(ps),'invalid source segment')
            meta+=word(ps[l-1]+1 if l else 0)
            if l:meta+=a.chains[k][l];counts['seeds']+=1
            counts['starts']+=1;meta+=word(r-l)
            for j in range(l,r):
                p=ps[j];allps.add(p);loc.append(p)
                available[a.occ_id[k,p]]=(p,k,j)
            counts['edges']+=r-l
            if r<len(ps):
                p=ps[r];idx=a.occ_id[k,p];occ.add(idx);meta+=b'\0'+word(idx)+word(p)
            else:
                term.add(a.head_id[k]);finished.add(k)
                meta+=b'\1'+word(a.head_id[k])+key_code(a.next[k],names)
        if compact:
            data=put_points(loc) if loc else b''
            positions+=varint(len(data))+data
        else:
            for p in loc:positions+=word(p)
    extra=sorted(allps-instance.output-instance.known.keys())
    missing=bytearray()
    for prev in sorted(set(instance.absence.values())-finished,key=lambda k:a.head_id.get(k,0)):
        i=a.head_id.get(prev,0);term.add(i)
        plus=a.by_key[prev][-1]+1 if prev is not None else 0
        h=a.chains[prev][-1] if prev is not None else K0
        missing+=word(i)+key_code(prev,names)+key_code(a.next[prev],names)+word(plus)
        if plus:missing+=h
    if outside is not None:
        for p,k in outside:available[a.occ_id[k,p]]=(p,k,None)
    ordered=sorted(available)
    rc=a.occ.at(a.occ.count);tc=a.term.at(a.term.count)
    helpers=bytearray();siblings=bytearray()
    for num,(start,count) in enumerate(frontier(a.occ.count,occ)):
        j=bisect_left(ordered,start)
        can=j+count<=len(ordered) and ordered[j]==start and ordered[j+count-1]==start+count-1
        if can and 2*w+hash_price*(4*count-2)<32:
            helpers+=word(num)+word(j)
            counts['derived_frontiers']+=1;counts['derived_points']+=count
        else:siblings+=rc.subroot(start,count)
    terminal_witness=b''.join(tc.subroot(s,n) for s,n in frontier(a.term.count,term))
    raw=b''.join(pack('>I',len(records[p]))+records[p] for p in sorted(instance.output))
    hashes=b''.join(a.raw[p] for p in extra)
    fields=(meta,positions,missing,raw,hashes,siblings,helpers,terminal_witness)
    work=dict(**counts,ghost_hashes=len(extra),immutable_points=len(occ),terminal_points=len(term),
              transmitted_occurrence_hashes=len(siblings)//32,transmitted_terminal_hashes=len(terminal_witness)//32,
              metadata_bytes=len(meta),positions_bytes=len(positions),gap_bytes=len(missing),helper_bytes=len(helpers),
              body_bytes=len(raw),digest_input_bytes=len(hashes),wire_bytes=sum(map(len,fields))+8+8*len(fields))
    return packed(fields,compact),work


def geometry(n,d,qs,size,wire):
    compact,(metadata,pos,holes,body,ghost,opaque,helpers,right)=unpack(wire)
    names=sorted(k for k,x in qs.items() if any(lo<hi for lo,hi,_ in x))
    w=width(n,d,size);r=Reader(metadata);pr=Reader(pos)
    spans={};positions={};wanted=set();coverage={}
    for k in names:
        segments=[];total=0
        for _ in range(r.number(w)):
            start=r.number(w);seed=r.take(32) if start else K0
            c=r.number(w);tag=r.number(1);index=r.number(w)
            require(tag<2,'unlicensed chain anchor')
            guard=key_read(r,names) if tag else r.number(w)
            segments.append((start,seed,c,tag,index,guard));total+=c
        if compact:
            sub=Reader(pr.take(natural(pr)))
            ps=tuple(get_points(sub,n,size)) if sub.data else ()
            sub.done();require(len(ps)==total,'incomplete shared positions')
        else:
            ps=tuple(pr.number(w) for _ in range(total))
        require(all(p<size for p in ps) and all(a<b for a,b in zip(ps,ps[1:])),'unordered or out-of-range chain rows')
        ans=selected(ps,qs[k]);wanted.update(ans)
        coverage[k]=scope(qs[k],ans);spans[k]=segments;positions[k]=ps
    r.done();pr.done()
    return (metadata,pos,holes,body,ghost,opaque,helpers,right),names,spans,positions,wanted,coverage



def read(n,d,occurrences,terminals,qs,size,known,wire,*,outside=None):
    fields,names,spans,positions,wanted,coverage=geometry(n,d,qs,size,wire)
    metadata,pos,holes,body,ghost,opaque,helpers,right=fields
    w=width(n,d,size)
    raw={};values=Reader(body)
    for p in sorted(wanted):raw[p]=values.take(values.number(4))
    values.done()
    h=dict(known(raw) if callable(known) else known)
    for p,data in raw.items():
        v=TreeHash.leaf(data)
        require(h.setdefault(p,v)==v,'different already authenticated raw payload')
    extras=sorted({p for ps in positions.values() for p in ps}-h.keys())
    require(len(ghost)==32*len(extras),'missing original hash for a replayed-only row')
    h.update((p,ghost[i*32:i*32+32]) for i,p in enumerate(extras))
    os={};ts={};gaps=[];available={}
    for k in names:
        cur=0;regions=[]
        for start,seed,c,tag,idx,guard in spans[k]:
            prior=start;state=seed
            for p in positions[k][cur:cur+c]:
                require(prior<=p,'wrong original predecessor')
                available[p,k]=(prior,state)
                state=key_step(prior,state,p,h[p]);prior=p+1
            if tag:
                require(0<idx<=d and 0<prior<=size and (guard is None or k<guard),'bad terminal licence')
                check_point(ts,idx,terminal(k,guard,prior,state));end=size;gaps.append((k,guard))
            else:
                require(idx<n and prior<=guard<size,'bad immutable successor licence')
                check_point(os,idx,successor(k,guard,prior,state));end=guard
            require(start<=end,'incorrect chain interval')
            regions.append((start,end));cur+=c
        if spans[k]:
            seen=Windows(regions)
            for lo,hi in zip(coverage[k].starts,coverage[k].ends):
                require(seen.count(lo,hi)==hi-lo,'an original demand is not covered by authenticated chain segments')
    r=Reader(holes);declared=[]
    while r.at<len(r.data):
        i=r.number(w);a,b=key_read(r,names),key_read(r,names);p=r.number(w)
        state=r.take(32) if p else K0
        require(i not in ts and i<=d and (a is None)==(i==0)==(p==0)
                and p<=size and (a is None or b is None or a<b),'wrong terminal gap')
        check_point(ts,i,terminal(a,b,p,state));gaps.append((a,b));declared.append((a,b))
    def empty(k,data):return any((a is None or a<k) and (b is None or k<b) for a,b in data)
    absent=[k for k in names if not spans[k]]
    require(all(empty(k,gaps) for k in absent) and all(any(empty(k,[v]) for k in absent) for v in declared),'unproved key absence')
    # Trusted chronological ordering makes a contiguous native subtree a contiguous fragment of known replay rows.
    mix={} if outside is None else outside
    require(not (available.keys() & mix.keys()),'repeated external chain event')
    pool=sorted(available.keys() | mix.keys())
    rr=Reader(helpers);sub={}
    while rr.at<len(rr.data):
        i,p=rr.number(w),rr.number(w);require(i not in sub,'repeated helper');sub[i]=p
    transcript=Reader(opaque);oroot={};cursor=0
    def frag(a,m):
        if m==1:
            p,k=pool[a];prior,state=(available if (p,k) in available else mix)[p,k];return successor(k,p,prior,state)
        b=split_size(m);return TreeHash.join(frag(a,b),frag(a+b,m-b))
    for i,(start,m) in enumerate(frontier(n,os)):
        if i in sub:
            at=sub.pop(i);require(cursor<=at and at+m<=len(pool),'wrong public chain-fragment bounds')
            oroot[start,m]=frag(at,m);cursor=at+m
        else:oroot[start,m]=transcript.take(32)
    transcript.done();require(not sub,'unused helper')
    if os:
        actual=visit(n,[(i,i+1) for i in sorted(os)],lambda a,m:oroot[a,m],os.__getitem__,TreeHash.join)
        require(actual==occurrences,'different immutable chronological fact')
    check_multi(d+1,terminals,ts,right)
    result={}
    for k,asks in qs.items():
        ps=positions.get(k,())
        for lo,hi,last in asks:
            require(0<=lo<=hi<=size,'source query exceeds original horizon')
            a,b=bisect_left(ps,lo),bisect_left(ps,hi)
            result[k,lo,hi,last]=tuple((p,raw[p]) for p in ps[max(a,b-1) if last else a:b])
    return result
