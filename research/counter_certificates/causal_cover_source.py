"""Issue a non-anticipating authenticated roll-forward state for exact completed bands and an explicit live root."""

from dataclasses import dataclass
from hashlib import sha256
from itertools import groupby
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import covering_history as cv
import cover_shape_edits as shapes
import external_prefix_caps as caps
import flat_sorted_source as flat
from fork_checkpoint import source_journal
from monotone_graph import Reader,field
from online_range_covers import OnlineRangeCovers
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_source_batch import aligned_widths
import snapshot_window_service as windows
from sorted_batch_edit import generate
from sorted_edit_source import peaks


@dataclass(frozen=True)
class State:
    cut:object
    shape:object
    first:int
    lower:int
    closed:int
    history:bytes
    catalogue:bytes

    def wire(self):
        return (self.cut.wire()+self.shape.encode()+pack('>QII',self.first,self.lower,self.closed)
                +self.history+self.catalogue)


def parse(claim,image,policy):
    r=Reader(claim)
    tag=r.take(8)
    require(tag in (b'CAclaim1',b'CAcore01') and r.take(32)==image and r.take(32)==policy,
            'incorrect issuer for the online range state')
    cut=flat.Cut.parse(r)
    shape=shapes.Shape(*(r.number(8) for _ in range(5)),r.take(32))
    state=State(cut,shape,r.number(8),r.number(4),r.number(4),r.take(32),r.take(32))
    count=r.number(1)
    require((tag==b'CAclaim1' and 1<=count<=2 or tag==b'CAcore01' and count==0)
            and shape.count==cut.count and state.first<=cut.size,'unapproved online origin')
    refs=tuple((r.take(32),r.take(32)) for _ in range(count))
    r.done()
    return state,refs


def parse_seeded(claim,image,policy,authorities):
    seed,covers,base=authorities
    prefix=claim[:8]
    if prefix==b'CAseed01':
        header=prefix+covers+base+policy
        kind=b'CAclaim1'
    else:
        require(prefix in (b'CAclaim2',b'CAcore02'),'different recursively seeded source')
        header=prefix+image+seed+covers+base+policy
        kind=b'CAclaim1' if prefix==b'CAclaim2' else b'CAcore01'
    require(claim.startswith(header),'unapproved historical seed provenance')
    return parse(kind+image+policy+claim[len(header):],image,policy)


class Stream:
    def __init__(self,source,material,*,start,stop):
        self.closed_bands=[]
        self.directory=Directory(TreeHash,True)
        self.shape_cache={}
        self.rows=[row for items in material.records[start:stop] for row in items]
        self.rows.sort()
        self.ids={(k,p):i for i,(k,p,_) in enumerate(self.rows)}
        self.events=[]
        self.first=self.lower=0
        self.epoch=0
        def capture(event):
            writing=self.epoch>start
            if event.kind=='advance' and writing:
                ids=sorted(self.ids[k,p] for k,p,_ in event.rows)
                tape=generate(event.before,event.after,event.rows)
                side=shapes.sidecar(event.before,tape,self.shape_cache)
                self.events.append(b'\0'+pack('>QI',event.after.head.size,len(ids))
                            +b''.join(pack('>I',i) for i in ids)+field(tape or None)+field(side or None))
            elif event.kind=='freeze':
                shape=shapes.describe(event.after,self.shape_cache)
                head=event.after.head
                band=cv.Band(self.first,head.size,self.lower,head.count,shape.height,shape.window,head.digest)
                self.directory.append_leaf(band.leaf())
                self.closed_bands.append(band)
                self.first=head.size+1
                self.lower=head.count+self.births[head.size]
                if writing:
                    self.events.append(b'\1'+field(shapes.freeze(event.before,event.after)))
        self.writer=OnlineRangeCovers(on_step=capture)
        self.states=[self.make_state(flat.GENESIS)]
        for epoch,(cut,batch) in enumerate(zip(material.cuts[1:stop+1],material.records[:stop],strict=True),1):
            self.epoch=epoch
            self.births={}
            for k,p,_ in batch:
                self.births[p]=self.births.get(p,0)+1
            self.writer.publish(cut.size,batch)
            self.states.append(self.make_state(cut))

    def make_state(self,origin):
        v=self.writer.current
        shape=shapes.describe(v,self.shape_cache)
        h=v.head
        cut=flat.Cut(origin.epoch,origin.size,origin.raw,origin.chain,h.count,h.digest)
        live=cv.Band(self.first,h.size,self.lower,h.count,shape.height,shape.window,h.digest)
        catalog=Directory(TreeHash,True)
        for band in [*self.closed_bands,live]:
            catalog.append_leaf(band.leaf())
        self.catalogue=catalog
        self.bands=[*self.closed_bands,live]
        self.stops=[x.size for x in self.bands]
        self.layouts=[*[c.view for c in self.writer.closed],v]
        return State(cut,shape,self.first,self.lower,len(self.closed_bands),self.directory.root(),catalog.root())


def make(image,s,m,stream,start,stop,previous,priors,*,seeded=None):
    before,after=stream.states[start],stream.states[stop]
    if seeded is not None:
        require(previous is not None,'missing trusted historical initialization')
        old,_=parse_seeded(previous,image,m.policy,seeded)
        require(old==before,'different source seed or initial active layout')
        body=bytearray(b'CAinput2'+image+b''.join(seeded)+m.policy+bytes([int(previous[:8]==b'CAseed01')])+field(previous))
    else:
        body=bytearray(b'CAinput1'+image+m.policy)
        if previous is None:
            require(start==0,'missing genuine previous source receipt');body.append(0)
        else:
            prior,_=parse(previous,image,m.policy)
            require(prior==before,'different old online data or signed cut')
            body.extend(b'\1'+field(previous))
    body.extend(peaks(s.tree.at(before.cut.size),before.cut.size)+
                peaks(stream.directory.at(before.closed),before.closed))
    body.extend(pack('>II',stop-start,len(stream.rows)))
    for k,p,v in stream.rows:
        body.extend(k.to_bytes(32,'big')+pack('>Q',p)+v)
    for t in range(start,stop):
        old,new=m.cuts[t].size,m.cuts[t+1].size
        groups=[(k,list(vals)) for k,vals in groupby(m.records[t],key=lambda row:row[0])]
        body.extend(pack('>II',new-old,len(groups)))
        pos=old
        for w in aligned_widths(old,new):
            body.extend(s.tree.at(new).subroot(pos,w));pos+=w
        for k,rows in groups:
            body.extend(k.to_bytes(32,'big')+pack('>I',len(rows)))
            body.extend(b''.join(pack('>I',stream.ids[k,p]) for _,p,_ in rows))
    order=sorted(range(len(stream.rows)),key=lambda i:(stream.rows[i][1],i))
    body.extend(b''.join(pack('>I',i) for i in order))
    body.extend(pack('>I',len(stream.events))+b''.join(stream.events)+bytes([len(priors)]))
    for i,j in priors:
        body.extend(i+field(j))
    if seeded is None:
        claim=(b'CAclaim1' if priors else b'CAcore01')+image
    else:
        claim=(b'CAclaim2' if priors else b'CAcore02')+image+b''.join(seeded)
    claim+=m.policy+after.wire()+bytes([len(priors)])
    claim+=b''.join(i+sha256(j).digest() for i,j in priors)
    return bytes(body),claim


def opened(kind,trust,image,native_image,host,notes,requests,context,*,window_overhead=None,seeded=None):
    parts=caps.decode(context)
    require(type(parts) is list and len(parts)==(2 if kind=='raw' else 3),'invalid online range envelope')
    with TemporaryDirectory() as temp:
        f=Path(temp)/'source.receipt';f.write_bytes(parts[0])
        j=verified_journal(host,image.hex(),f)
    state,refs=parse(j,image,trust.policy) if seeded is None else parse_seeded(j,image,trust.policy,seeded)
    require(bool(refs),'unendorsed online range source')
    end=state.cut
    if window_overhead is not None:
        from pascal_range_index import exact_height
        require(window_overhead>=0 and state.shape.window<=exact_height(state.lower)+window_overhead,
                'live native frontier exceeds client budget')
    if kind=='raw':
        from shared_window_genesis_head import read_digest
        require(trust.parts[2]==2 and refs==((trust.raw_image,sha256(source_journal(trust.policy,end.size,end.epoch,end.chain)).digest()),),
                'different original raw mapper')
        read_digest(trust.origin,end.size,end.raw,parts[1],notes)
        original=None
    else:
        prior=parts[1]
        if prior[:8]==b'ASold001':
            prior=windows.expand_endpoint(kind,trust,requests,prior,end.size,end.epoch,end.chain,end.raw)
        original=flat.bind_authorities(kind,trust,native_image,prior,trust.policy,end,refs,parts[2],notes)
    band=cv.Band(state.first,end.size,state.lower,end.count,state.shape.height,state.shape.window,end.digest)
    exposed=SimpleNamespace(epoch=end.epoch,size=end.size,raw=end.raw,chain=end.chain,
                            active_band=band,closed_root=state.history)
    return (exposed,state.closed+1,state.catalogue,original),state.shape.window
