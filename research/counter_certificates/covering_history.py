"""Exact-frontier snapshots grouped by the true occurrence count of each signed raw prefix."""

from bisect import bisect_left
from dataclasses import dataclass
from hashlib import sha256
from itertools import groupby
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import compact_snapshot_hash as compact
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import flat_sorted_source as flat
from fork_checkpoint import source_journal
from monotone_graph import Reader,field
from packed_digit_runs import require
from pascal_range_index import Layout,exact_height
from pascal_source_native import old_shape
from rank_page_cover import Directory,split_size
import rank_envelope_batch as ranks
from range_shape_custody import shape_tape
from rfc_source_batch import aligned_widths
import shared_issuance_cover as issued
import snapshot_window_service as windows
import sorted_edit_raw_service as raw_service
from snapshot_hash_archive import read as read_sorted
from vindex_history import digest,uint


def schedule(rows,end):
    """Chronological permutation and all bands of attainable finite range capacity."""
    n=len(rows)
    order=sorted(range(n),key=lambda i:(rows[i][1],i))
    out=[]
    first=lower=count=0
    for pos,group in groupby(order,key=lambda i:rows[i][1]):
        next_count=count+sum(1 for _ in group)
        if not count or exact_height(next_count)!=exact_height(count):
            out.append((first,pos,lower,count))
            first,lower=pos+1,next_count
        count=next_count
    out.append((first,end,lower,count))
    return order,out


@dataclass(frozen=True)
class Band:
    first:int
    size:int
    lower:int
    count:int
    height:int
    hidden:int
    digest:bytes

    def wire(self):
        return pack('>QQIIII',self.first,self.size,self.lower,self.count,self.height,self.hidden)+self.digest

    def leaf(self):
        return TreeHash.leaf(b'CVband01'+self.wire())

    @classmethod
    def parse(cls,data,*,max_window=None):
        r=Reader(data)
        out=cls(r.number(8),r.number(8),r.number(4),r.number(4),r.number(4),r.number(4),r.take(32))
        r.done()
        require(out.first<=out.size and out.lower<=out.count and out.height<=out.hidden<=(exact_height(out.lower) if max_window is None else max_window),
                'invalid old range guarantee')
        return out


class Material:
    def __init__(self,rows,end):
        self.rows=sorted(rows)
        self.order,bands=schedule(self.rows,end)
        n=len(self.rows)
        # When visiting old covers backwards, remove a tuple from the ordered live list exactly once.
        prior=[i-1 for i in range(n)]
        after=[i+1 for i in range(n)]
        head=0
        active=n
        self.layouts=[]
        self.bands=[]
        self.ranks=[]
        for first,stop,lower,count in reversed(bands):
            while active>count:
                active-=1
                k=self.order[active]
                a,b=prior[k],after[k]
                if a<0:
                    head=b
                else:
                    after[a]=b
                if b<n:
                    prior[b]=a
            indices=[]
            k=head
            while k<n:
                indices.append(k)
                k=after[k]
            require(len(indices)==count,'incorrect cover selection')
            layout=Layout([self.rows[i] for i in indices],mode='exact')
            h=max((l+r for l,r in layout.directions()),default=0)
            cost=layout.worst_interval()[0]
            require(cost<=exact_height(lower),'shape exceeds its smallest raw prefix budget')
            self.layouts.append(layout);self.ranks.append(indices)
            self.bands.append(Band(first,stop,lower,count,h,cost,layout.digest))
        self.bands.reverse();self.layouts.reverse();self.ranks.reverse()
        self.stops=[b.size for b in self.bands]
        self.catalogue=Directory(TreeHash,True)
        for band in self.bands:
            self.catalogue.append_leaf(band.leaf())


def make(mode,s,m,archive,covers,priors,*,bootstrap=None,claim=None):
    end=m.cuts[-1]
    n=end.size
    p=end.count
    body=bytearray(b'CVinpt01'+bytes([mode])+m.policy+pack('>IQI',end.epoch,n,p))
    parent=bytes(32);refs=()
    if mode==0:
        parent=bootstrap
        anchored=flat.Anchor.parse(claim)
        require(anchored.last==end and digest(bootstrap),'different authorized terminal')
        body.extend(bootstrap+field(claim));refs=anchored.certified
    elif mode==1:
        require(1<=len(priors)<=2,'incorrect original provenance')
        refs=tuple((i,sha256(j).digest()) for i,j in priors)
        body.extend(bytes([len(priors)])+b''.join(i+field(j) for i,j in priors))
    else:
        require(mode==2 and not priors,'invalid calculation-only profile')
    ids={}
    for i,(k,pos,v) in enumerate(covers.rows):
        body.extend(k.to_bytes(32,'big')+pack('>Q',pos)+v)
        ids[k,pos]=i
    if mode==0:
        old,tape,values=old_shape(archive)
        require(old==(p,end.digest) and values==[archive.terms[k] for k in sorted(archive.terms)],'wrong final source sequence')
        body.extend(tape)
    else:
        for t,rows in enumerate(m.records):
            first,stop=m.cuts[t].size,m.cuts[t+1].size
            groups=[(k,list(vals)) for k,vals in groupby(rows,key=lambda a:a[0])]
            body.extend(pack('>II',stop-first,len(groups)))
            start=first
            for w in aligned_widths(first,stop):
                body.extend(s.tree.at(stop).subroot(start,w));start+=w
            for k,group in groups:
                body.extend(k.to_bytes(32,'big')+pack('>I',len(group)))
                for _,pos,_ in group:
                    body.extend(pack('>I',ids[k,pos]))
    body.extend(b''.join(pack('>I',i) for i in covers.order))
    for layout,indices in zip(covers.layouts,covers.ranks,strict=True):
        body.extend(shape_tape(layout.root))
        if len(indices)!=p:
            body.extend(b''.join(pack('>I',i) for i in indices))
    tag=b'CVcore01' if mode==2 else b'CVclaim1'
    journal=(tag+bytes([mode])+parent+m.policy+pack('>IQ',end.epoch,n)+end.raw+end.chain+
             pack('>II',p,len(covers.bands))+covers.catalogue.root())
    if mode!=2:
        journal+=bytes([len(refs)])+b''.join(i+j for i,j in refs)
    return bytes(body),journal


def _paths(count,selected,visit):
    def walk(i,n,a,b):
        if a==b:
            return visit(i,n,False)
        if n==1:
            return visit(i,n,True)
        k=split_size(n)
        m=bisect_left(selected,i+k,a,b)
        return TreeHash.join(walk(i,k,a,m),walk(i+k,n-k,m,b))
    return walk(0,count,0,len(selected))


def _groups(positions,requests,bands):
    stops=[bands[i].size for i in positions]
    out={i:[] for i in positions}
    for j,(size,_) in enumerate(requests):
        candidate=bisect_left(stops,size)
        require(candidate<len(positions),'missing historical collection')
        i=positions[candidate]
        require(bands[i].first<=size,'different original cutoff band')
        out[i].append(j)
    return out


def build(s,m,covers,kind,questions,*,early=False,shared=False,known_live=False):
    end=m.cuts[-1]
    if kind=='raw':
        norm,pins,_=raw_service.parameters(questions,end)
        view=[]
        sizes=[q[0] for q in questions]
    else:
        epochs=sorted({end.epoch,*[q[0] for q in questions]})
        norm,pins=windows.parameters(kind,s.sources[kind],{i:s.views[kind][i] for i in epochs},questions,end.size,end.raw)
        view=s.catalogues[kind].prove(epochs)
        sizes=[q[1] for q in questions]
    if early or shared:
        sizes=[hi if lo<hi else 0 for _,lo,hi,_ in norm]
    if shared:
        sizes=[max(sizes,default=0)]*len(sizes)
    chosen=sorted({bisect_left(covers.stops,n) for n in sizes})
    groups=_groups(chosen,zip(sizes,norm),covers.bands)
    entries=[]
    leaves={}
    for i,js in groups.items():
        band=covers.bands[i]
        q=[norm[j] for j in js]
        body=covers.layouts[i].prove(q,s.raw)
        entries.append([i,band.wire(),compact.compact(band,q,body)])
        leaves[i]=band.leaf()
    hidden=[]
    catalog_size=len(covers.bands)
    latest=None
    if known_live:
        catalog_size-=1
        if chosen and chosen[-1]==catalog_size:
            chosen=chosen[:-1]
            latest=entries.pop()[2]
    tree=covers.catalogue.at(catalog_size)
    def item(i,n,included):
        if included:
            return leaves[i]
        d=tree.subroot(i,n);hidden.append(d);return d
    if chosen or not known_live:
        assert _paths(catalog_size,chosen,item)==tree.root
    links=bytearray()
    ranks._raw_packet(s.tree.at(end.size),ranks._params(end.size,pins),(),pins,links)
    tag=b'CVshare1' if shared else b'CVearly1' if early else b'CVquery1'
    if known_live:
        return [b'CVlive01',tag,view,bytes(links),b''.join(hidden),entries,latest]
    return [tag,view,bytes(links),b''.join(hidden),entries]


def open_source(kind,trust,image,base_image,native_image,host,notes,questions,ctx):
    parts=caps.decode(ctx)
    require(type(parts) is list and len(parts)==(2 if kind=='raw' else 3),'invalid covering source envelope')
    with TemporaryDirectory() as temp:
        cert=Path(temp)/'source.receipt';cert.write_bytes(parts[0])
        data=verified_journal(host,image,cert)
    r=Reader(data)
    require(r.take(8)==b'CVclaim1','unendorsed covering catalogue')
    mode=r.number(1)
    require(mode in (0,1) and r.take(32)==(base_image if mode==0 else bytes(32)),'incorrect covering authority')
    policy=r.take(32);epochs,n=r.number(4),r.number(8);raw,chain=r.take(32),r.take(32)
    p,w,root=r.number(4),r.number(4),r.take(32)
    k=r.number(1);refs=tuple((r.take(32),r.take(32)) for _ in range(k));r.done()
    require(0<epochs<=n and 1<=w<=2+exact_height(p) and 1<=k<=2 and policy==trust.policy,'unapproved policy or horizon')
    end=SimpleNamespace(epoch=epochs,size=n,raw=raw,chain=chain)
    if kind=='raw':
        from shared_window_genesis_head import read_digest
        require(trust.parts[2]==2 and refs==((trust.raw_image,sha256(source_journal(policy,n,epochs,chain)).digest()),),
                'wrong original raw mapper')
        read_digest(trust.origin,n,raw,parts[1],notes)
        original=None
    else:
        prior=parts[1]
        if prior[:8]==b'ASold001':
            prior=windows.expand_endpoint(kind,trust,questions,prior,n,epochs,chain,raw)
        original=flat.bind_authorities(kind,trust,native_image,prior,policy,end,refs,parts[2],notes)
    return end,w,root,original


def read(kind,opened,questions,packet,*,live_max=None):
    end,n,root,original=opened
    known=type(packet) is list and len(packet)==7 and packet[0]==b'CVlive01'
    if known:
        require(hasattr(end,'active_band'),'missing separately authenticated live root')
        _,rule,view,links,hidden,entries,latest=packet
    else:
        require(type(packet) is list and len(packet)==5,'wrong cover query')
        rule,view,links,hidden,entries=packet
        latest=None
    require(rule in (b'CVquery1',b'CVearly1',b'CVshare1'),'unknown cover selection')
    if kind=='raw':
        require(view==[],'unexpected original auxiliary state')
        norm,pins,_=raw_service.parameters(questions,end)
        sizes=[q[0] for q in questions]
    else:
        epochs=sorted({end.epoch,*[q[0] for q in questions]})
        views,_=issued.verify_with_clocks(original,epochs,view)
        norm,pins=windows.parameters(kind,original,views,questions,end.size,end.raw)
        sizes=[q[1] for q in questions]
    if rule in (b'CVearly1',b'CVshare1'):
        sizes=[hi if lo<hi else 0 for _,lo,hi,_ in norm]
    if rule==b'CVshare1':
        sizes=[max(sizes,default=0)]*len(sizes)
    wire=Reader(links)
    ranks._read_raw(end.size,ranks._params(end.size,pins),(),pins,{},wire);wire.done()
    require(type(entries) is list and len(entries)<=min(n,len(questions)),'extra historical roots')
    bands={};bodies={}
    for i,band,proof in entries:
        require(uint(i) and i<n-int(known) and (not bands or i>last),'unexpected covering id')
        bands[i]=Band.parse(band,max_window=live_max if i==n-1 else None);bodies[i]=proof;last=i
        require(bands[i].size<=end.size,'cover extends beyond verified original')
    selected=list(bands)
    wire=Reader(hidden)
    if selected or not known:
        require(_paths(n-int(known),selected,lambda i,_,inside:bands[i].leaf() if inside else wire.take(32))==
                (end.closed_root if known else root),'different authenticated covering root')
    wire.done()
    if known and latest is not None:
        bands[n-1]=end.active_band;bodies[n-1]=latest;selected.append(n-1)
    sets=_groups(selected,zip(sizes,norm),bands)
    result=[None]*len(questions)
    for i,js in sets.items():
        require(js,'unused archived cover')
        values=read_sorted(bands[i],[norm[j] for j in js],bodies[i])
        for j,item in zip(js,values,strict=True):
            result[j]=item
    return tuple(result)
