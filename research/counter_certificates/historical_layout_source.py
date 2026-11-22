"""Share immutable native joins across all issued old and new sorted roots and bind every selected prefix."""

from dataclasses import replace
from hashlib import sha256
from itertools import groupby
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory

from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import flat_sorted_source as flat
from fork_checkpoint import source_journal
from monotone_graph import Reader,field
from packed_digit_runs import require
from rank_page_cover import Directory,split_size
from rfc_source_batch import aligned_widths
import snapshot_window_service as windows
import sorted_edit_raw_service as raw
from vindex_history import digest


EMPTY=(1<<32)-1


class Expressions:
    def __init__(self,ordered,hashes):
        self.ids={hashes[key]:i for i,key in enumerate(ordered)}
        require(len(self.ids)==len(ordered),'duplicate flat occurrence digest')
        self.n=len(ordered)
        self.measures=[(0,0,0,0)]*self.n
        self.pairs=[]

    def join(self,expected,a,b):
        if expected in self.ids:
            return self.ids[expected]
        require(a!=EMPTY and b!=EMPTY,'empty child of a binary source expression')
        h,l,r,w=self.measures[a]
        hh,ll,rr,ww=self.measures[b]
        i=len(self.measures)
        self.pairs.append((a,b))
        self.measures.append((1+max(h,hh),max(1+l,ll),max(r,1+rr),max(1+max(w,ww),r+ll)))
        self.ids[expected]=i
        return i

    def native(self,node):
        if node is None:
            return EMPTY
        if node.digest in self.ids:
            return self.ids[node.digest]
        return self.join(node.digest,self.native(node.left),self.native(node.right))

    def old(self,snapshot):
        def walk(pid,start,n):
            if not n:
                return EMPTY
            p=snapshot.page(pid)
            if n==1 and p.level:
                child=p.slots[start]
                return walk(child,0,len(snapshot.page(child).slots))
            _,digest=snapshot.summary(pid,start,n)
            if digest in self.ids:
                return self.ids[digest]
            require(n>1,'unknown authorized source occurrence')
            m=split_size(n)
            return self.join(digest,walk(pid,start,m),walk(pid,start+m,n-m))
        root=snapshot.head.page
        return walk(root,0,len(snapshot.page(root).slots))


class Material:
    opening=flat.Material.opening
    def __init__(self,original,layout):
        self.policy=original.policy
        self.frames=original.frames
        self.cuts=[flat.GENESIS]
        self.catalogue=Directory(TreeHash,True)
        for old,head in zip(original.cuts[1:],layout.heads[1:],strict=True):
            require((old.size,old.count)==(head.size,head.count),'new layout epoch differs')
            current=replace(old,digest=head.digest)
            self.cuts.append(current)
            self.catalogue.append_leaf(current.leaf())


def make(mode,source,material,old,layout,priors,*,base_claim=None,base_image=None):
    require(mode in (0,1,2,3),'unknown source normalization profile')
    ordered=sorted(old.terms)
    keys={key:i for i,key in enumerate(ordered)}
    dag=Expressions(ordered,old.terms)
    p=len(ordered);epochs=len(material.frames)
    body=bytearray(b'HJDAG001'+bytes([mode])+material.policy+pack('>II',epochs,p))
    target=Material(material,layout)
    parent=bytes(32)
    if mode<=1:
        require(digest(base_image) and isinstance(base_claim,bytes),'original sorted certificate missing')
        anchor=flat.Anchor.parse(base_claim)
        require(anchor.last==material.cuts[-1] and anchor.catalogue==material.catalogue.root(),'wrong original history')
        certified=anchor.certified
        body.extend(base_image+field(base_claim))
        parent=base_image
    else:
        certified=tuple((image,sha256(journal).digest()) for image,journal in priors)
        if mode==2:
            require(1<=len(priors)<=2,'missing source issuer')
            body.extend(bytes([len(priors)])+b''.join(image+field(journal) for image,journal in priors))
        else:
            require(not priors,'unbound normalization is a separate public statement')
    born={ (k,p):t for t,frame in enumerate(material.records,1) for k,p,_ in frame }
    for k,pos in ordered:
        if mode==0:
            body.extend(pack('>I',born[k,pos])+old.terms[k,pos])
        else:
            body.extend(k.to_bytes(32,'big')+pack('>Q',pos)+old.raw_hashes[pos])
    middle=bytearray()
    hmax=wmax=0
    for epoch,(orig,head,rows) in enumerate(zip(material.cuts[1:],layout.heads[1:],material.records,strict=True),1):
        if mode<=1:
            middle.extend(orig.wire())
            if mode==0 or epoch==epochs:
                middle.extend(pack('>I',dag.old(old.snapshot(epoch))))
        else:
            groups=[(k,list(vals)) for k,vals in groupby(rows,key=lambda row:row[0])]
            prior=material.cuts[epoch-1].size
            middle.extend(pack('>II',orig.size-prior,len(groups)))
            start=prior
            view=source.tree.at(orig.size)
            for width in aligned_widths(start,orig.size):
                middle.extend(view.subroot(start,width))
                start+=width
            for k,items in groups:
                middle.extend(k.to_bytes(32,'big')+pack('>I',len(items)))
                for _,pos,_ in items:
                    middle.extend(pack('>I',keys[k,pos]))
        which=dag.native(head.page)
        middle.extend(pack('>I',which))
        if which!=EMPTY:
            hmax=max(hmax,dag.measures[which][0])
            wmax=max(wmax,dag.measures[which][3])
    body.extend(pack('>I',len(dag.pairs)))
    body.extend(b''.join(pack('>II',*v) for v in dag.pairs))
    body.extend(middle)
    if mode==3:
        projected=material.policy+target.cuts[-1].wire()+target.catalogue.root()
        tag=b'HJcore01'
    else:
        projected=flat.Anchor(material.policy,target.cuts[-1],target.catalogue.root(),certified).wire()
        tag=b'HJclm001'
    claim=tag+bytes([mode])+parent+pack('>II',hmax,wmax)+projected
    return bytes(body),claim,dict(distinct_joins=len(dag.pairs),postings=p,epochs=epochs,mode=mode,
             height=hmax,worst_range=wmax,catalogue_root=target.catalogue.root().hex(),witness_bytes=len(body))


def auth(host,image,origin,receipt):
    with TemporaryDirectory() as home:
        f=Path(home)/'history.receipt'
        f.write_bytes(receipt)
        journal=verified_journal(host,image,f)
    r=Reader(journal)
    require(r.take(8)==b'HJclm001','unendorsed historical relation')
    mode=r.number(1)
    require(mode in (0,1,2) and r.take(32)==(origin if mode in (0,1) else bytes(32)),'wrong historical source authority')
    budgets=r.number(4),r.number(4)
    return r.take(len(r.data)-r.at),budgets


def cold(kind,trust,image,base,native_image,host,notes,questions,context,packet):
    parts=caps.decode(context)
    require(type(parts) is list and len(parts)==(2 if kind=='raw' else 3),'missing historical source custody')
    claim,fees=auth(host,image,base,parts[0])
    anchor=flat.Anchor.parse(claim)
    end=anchor.last
    if kind=='raw':
        wanted=source_journal(trust.policy,end.size,end.epoch,end.chain)
        require(anchor.policy==trust.policy and trust.parts[2]==2 and
                anchor.certified==((trust.raw_image,sha256(wanted).digest()),),'unapproved original cumulative mapper')
        from shared_window_genesis_head import read_digest
        read_digest(trust.origin,end.size,end.raw,parts[1],notes)
        return raw.read(end,anchor.catalogue,questions,packet),fees
    prior=parts[1]
    if prior[:8]==b'ASold001':
        prior=windows.expand_endpoint(kind,trust,questions,prior,end.size,end.epoch,end.chain,end.raw)
    approved=flat.bind(kind,trust,native_image,prior,claim,parts[2],notes)
    return windows.read(approved,questions,packet),fees
