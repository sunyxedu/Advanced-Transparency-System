"""Authorize complete per-key raw-position lists and original RFC anchor hashes under a resolved CPCARRY1 child receipt."""

from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from struct import pack,unpack
from types import SimpleNamespace

import external_prefix_caps as caps
from checkpoint_manifest import compact_ref
from rfc_source_batch import aligned_widths
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
from flat_sorted_source import opened_group
from original_anchor_projection import anchor_digest,checked_span,coordinates,optimize
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path,verify_inclusion
from shared_manifest_source import stored_frame


AREA=Path('tmp/original-anchor-source-2026-11-23')
APPROVED_PROJECTION='a5a71645b6f129544fb5514cf45f40abb15518be3410be69794535a2db474d51'


def position_digest(n,items):
    items=tuple(items);coordinates(n,items);return sha256(b'OAposit1'+pack('>QQ',n,len(items))+b''.join(pack('>Q',p) for p in items)).digest()


@dataclass(frozen=True)
class Row:
    epoch:int
    n:int
    key:bytes
    raw:bytes
    positions:tuple
    spans:tuple
    cover:bytes

    def leaf(self):
        require(type(self.epoch) is int and 0<=self.epoch<1<<32 and
                all(type(v) is bytes and len(v)==32 for v in (self.key,self.raw,self.cover)),'invalid source-row fields')
        require(self.spans==tuple(sorted(set(self.spans))),'noncanonical anchor choice')
        for span in self.spans:checked_span(self.n,span)
        fields=b'OArow001'+pack('>IQ',self.epoch,self.n)+self.key+self.raw+position_digest(self.n,self.positions)+self.cover
        return TreeHash.leaf(fields)


@dataclass(frozen=True)
class Authority:
    parent:bytes
    source_journal:bytes
    final_raw:bytes
    count:int
    catalogue:bytes

    def journal(self):
        return b'OAcert01'+self.parent+self.source_journal+self.final_raw+pack('>I',self.count)+self.catalogue


def authorise(trust,projection_image,host,receipt,signed,notes):
    raw=verified_journal(host,projection_image,receipt)
    require(len(raw)==192 and raw[:8]==b'OAcert01' and raw[8:40]==trust.raw_image,'incorrect projection or original image')
    previous=raw[40:124]
    require(previous[:40]==b'CPCARRY1'+trust.policy,'different proved original source policy')
    n,e=unpack('>QI',previous[40:52]);count=unpack('>I',raw[156:160])[0]
    require(0<e<=n and count>0,'empty or malformed original projection')
    signed_link(trust.origin,signed,SimpleNamespace(size=n,raw=raw[124:156]),notes)
    return Authority(trust.raw_image,previous,raw[124:156],count,raw[160:])


def open_row(authority,index,row,path):
    require(row.n<=int.from_bytes(authority.source_journal[40:48],'big') and
            row.epoch<=int.from_bytes(authority.source_journal[48:52],'big'),'row outside source')
    verify_inclusion(authority.count,index,row.leaf(),authority.catalogue,tuple(path))
    return row


def names_for(labels):
    counts=Counter(k for items in labels for k in set(items));require(counts,'expected at least one real source key')
    popular=min(counts,key=lambda k:(-counts[k],k));other=[k for k in counts if k!=popular]
    sparse=min(other,key=lambda k:(counts[k],k)) if other else popular
    absent=b'oa-original-source-unregistered';require(absent not in counts,'missing absent control')
    return tuple(dict.fromkeys((popular,sparse,absent)))


def make_job(source,epochs,receipt_journal,*,names=None,choose=None):
    """choose(epoch, original_view, numeric_route, positions) may skip the row with None or supply sorted unique native spans."""
    views=source.views['ordinary'][:epochs+1];require(len(views)==epochs+1 and views[0].size==0,'missing genuine source cuts')
    last=views[-1];labels=source.labels[:last.size];names=names or names_for(labels)
    routes={route(k):k for k in names};require(len(routes)==len(names),'duplicate selected key')
    if isinstance(source.trust.raw_image,str):raise ValueError('expected binary original image ID')
    parent=source.trust.raw_image;expected_policy=source.trust.policy
    require(receipt_journal[:40]==b'CPCARRY1'+expected_policy and receipt_journal[40:52]==pack('>QI',last.size,epochs),'wrong original cut')
    keys={k:[p for p,record in enumerate(labels) if name in record] for k,name in routes.items()}
    rows=[];catalogue=Directory(TreeHash,True);bounds=set()
    raw=source.tree
    for e,view in enumerate(views):
        manifest_cut=raw.at(view.size);require(manifest_cut.root==view.raw,'different original raw endpoint')
        for k in sorted(routes):
            hits=tuple(p for p in keys[k] if p<view.size)
            spans=optimize(view.size,hits,anchor_cost=2).anchors if choose is None else choose(e,view,k,hits)
            if spans is None:continue
            spans=tuple(spans);require(spans==tuple(sorted(set(spans))),'expected distinct ordered native anchors')
            for span in spans:checked_span(view.size,span)
            digest=anchor_digest(view.size,spans,manifest_cut.subroot)
            row=Row(e,view.size,k.to_bytes(32,'big'),view.raw,hits,spans,digest);rows.append(row);catalogue.append_leaf(row.leaf())
            for a,w in spans:bounds.update((a,a+w))
    require(rows,'empty raw-anchor catalogue');last_needed={int.from_bytes(v.key,'big'):v.epoch for v in rows}
    bounds=sorted(bounds);wire=bytearray(b'OAinput1'+parent+receipt_journal+pack('>I',len(rows)));offsets={}
    for row in rows:
        wire.extend(pack('>IQ',row.epoch,row.n)+row.key+pack('>I',len(row.spans)))
        for lo,w in row.spans:
            offsets.setdefault('coordinate',len(wire));wire.extend(pack('>QQ',lo,w))
    top=raw.at(last.size);chain=sha256(b'CPCHAIN0').digest()
    def fragment(a,w):
        j=bisect_right(bounds,a)
        if j<len(bounds) and bounds[j]<a+w:
            fragment(a,w//2);fragment(a+w//2,w//2)
        else:
            offsets.setdefault('raw_fragment',len(wire));wire.extend(top.subroot(a,w))
    for e,(before,after) in enumerate(zip(views,views[1:]),1):
        header,groups=stored_frame(source,e-1,before.size,after.size,rows=True)
        wire.extend(pack('>II',header.count,len(groups)));a=before.size
        for w in aligned_widths(a,after.size):fragment(a,w);a+=w
        for k,node in groups:
            offsets.setdefault('group',len(wire));wire.extend(k.to_bytes(32,'big')+compact_ref(node.ref))
            if last_needed.get(k,0)>=e:
                for p,value in opened_group(node):
                    offsets.setdefault('position',len(wire));wire.extend(pack('>Q',p)+value)
        chain=sha256(b'CPCHAIN1'+chain+header.statement).digest()
    require(receipt_journal[52:]==chain,'normalized frames fail to open original CPCARRY journal')
    claim=Authority(parent,receipt_journal,last.raw,len(rows),catalogue.root())
    proofs=[tuple(inclusion_path(catalogue.at(len(rows)),i)) for i in range(len(rows))]
    return claim,bytes(wire),tuple(rows),proofs,routes,offsets


def export_sample(home,raw,names,rows,proofs,signed,parent_receipt):
    data=[b'OAsamp01',raw,[[k.to_bytes(32,'big'),v] for k,v in sorted(names.items())],signed,str(parent_receipt),
          [[r.epoch,r.n,r.key,r.raw,r.positions,r.spans,r.cover,p] for r,p in zip(rows,proofs,strict=True)]]
    (home/'sample.cbor').write_bytes(caps.encode(data))


def load_sample(case,n,home=AREA):
    from check_shared_window_genesis import config
    _,trust,_,_,_,notes=config(case);host=Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host')
    folder=home/(case+str(n));tag,raw,names,signed,parent,records=caps.decode((folder/'sample.cbor').read_bytes())
    require(tag==b'OAsamp01','incorrect projection fixture')
    rows=[];paths=[];tree=Directory(TreeHash,True)
    for record in raw:tree.append_leaf(TreeHash.leaf(record))
    for epoch,size,k,root,pos,spans,cover,path in records:
        rows.append(Row(epoch,size,k,root,tuple(pos),tuple(map(tuple,spans)),cover));paths.append(tuple(path))
    require((home/'guest.id').read_text().strip()==APPROVED_PROJECTION,'fixture binary differs from the installed verifier')
    return SimpleNamespace(folder=folder,receipt=folder/'receipt',image=APPROVED_PROJECTION,trust=trust,host=host,notes=notes,
        parent_receipt=Path(parent),signed=signed,raw=raw,tree=tree,names=dict(names),rows=rows,paths=paths)
