"""Project both issued native histories onto publicly requested fields without visiting a source manifest or a posting."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from struct import pack,unpack
from types import SimpleNamespace

import binary_historical_control as bi
from ct_cold_disclosure import TreeHash,visit
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
from packed_digit_runs import require
from rank_page_cover import Directory
import registered_rows as bg


APPROVED='c69879bb978b8f458fc5568661572b9ac519abb1eada7e8080c3c5b7a0118b33'
AREA=Path('tmp/dual-native-view-source-2026-11-23')


def trust_digest(trust,images):
    return sha256(b'DYtrust1'+bytes.fromhex(images['ordinary'])+bytes.fromhex(images['grouped'])+
                  bytes([trust.bits])+trust.rules().scope+trust.raw_image).digest()


def public_leaf(epoch,n,raw,mapping,group):
    require(type(epoch) is int and type(n) is int and 0<=epoch<=n<1<<64 and
            all(type(h) is bytes and len(h)==32 for h in (raw,mapping,group)),'invalid original public view')
    return TreeHash.leaf(b'DYrow001'+pack('>QQ',epoch,n)+raw+mapping+group)


def pair_root(a,b):return sha256(b'DYroots1'+a+b).digest()


def peaks(tree):
    return b''.join(p for p in reversed(tree.peaks) if p is not None)


@dataclass(frozen=True)
class Certificate:
    binding:bytes
    epochs:int
    n:int
    raw:bytes
    views:bytes
    original_histories:bytes

    def wire(self):
        return b'DYpair01'+bytes.fromhex(APPROVED)+self.binding+pack('>QQ',self.epochs,self.n)+self.raw+self.views+self.original_histories


def authorise(trust,images,host,receipt,signature,notes):
    j=verified_journal(host,APPROVED,receipt);binding=trust_digest(trust,images)
    require(len(j)==184 and j[:72]==b'DYpair01'+bytes.fromhex(APPROVED)+binding,'unapproved original pair projection')
    e,n=unpack('>QQ',j[72:88]);require(0<e<=n and e<1<<trust.bits,'invalid terminal original cut')
    record=Certificate(binding,e,n,j[88:120],j[120:152],j[152:184])
    signed_link(trust.origin,signature,SimpleNamespace(size=n,raw=record.raw),notes)
    return record


def payload(x,y):
    c=y.cut;require(c.size==x.size and c.raw==x.raw and c.events==c.rows,'ordinary and grouped raw views disagree')
    return pack('>Q',x.size)+x.raw+x.mapping+y.root+c.continuation+pack('>Q',c.events)+c.journal+c.tape


def build_job(source,old_epoch=0,previous=None,*,save_frontier=None):
    native=[verified_journal(source.host,source.images[k],source.receipts[k]) for k in ('ordinary','grouped')]
    ordinary,grouped=source.views['ordinary'],source.views['grouped'];E=len(ordinary)-1
    require(0<=old_epoch<E and (previous is not None)==bool(old_epoch),'incorrect old paired endpoint')
    params=source.trust.rules();a=Directory(TreeHash,True);b=Directory(TreeHash,True);c=Directory(TreeHash,True)
    rows=[(e,x.size,x.raw,x.mapping,y.root) for e,(x,y) in enumerate(zip(ordinary,grouped,strict=True))]
    c.append_leaf(public_leaf(*rows[0]))
    head=b'DYinput1'+bytes.fromhex(APPROVED)+b''.join(bytes.fromhex(source.images[k])+pack('>I',len(j))+j
                         for k,j in zip(('ordinary','grouped'),native,strict=True))
    opening=b'\0' if not old_epoch else None;body=bytearray()
    for e,(x,y) in enumerate(zip(ordinary[1:],grouped[1:],strict=True),1):
        v=payload(x,y);a.append_leaf(bi.record(params,e,x,y.cut.continuation));b.append_leaf(bg.issued_leaf(params,e,y.root,y.cut))
        c.append_leaf(public_leaf(*rows[e]))
        if e==old_epoch:
            require((previous.epochs,previous.n,previous.raw,previous.views,previous.original_histories)==
                    (e,x.size,x.raw,c.root(),pair_root(a.root(),b.root())),'false prior original catalogues')
            opening=b'\1'+previous.wire()+peaks(a)+peaks(b)+peaks(c)
        if old_epoch<e<E:body.extend(v)
    require(a.root()==source.sources['ordinary'][1].history and b.root()==source.sources['grouped'][1].history,
            'different real starting issued catalogue')
    end=ordinary[-1];claim=Certificate(trust_digest(source.trust,source.images),E,end.size,end.raw,c.root(),pair_root(a.root(),b.root()))
    if save_frontier is not None:save_frontier(peaks(a)+peaks(b)+peaks(c))
    return head+opening+body,claim,c.at(E+1),rows


def prove_views(tree,indices):
    indices=tuple(sorted(set(indices)));require(indices and indices[0]>=0 and indices[-1]<tree.n,'out of range public old view')
    words=[]
    visit(tree.n,[(i,i+1) for i in indices],lambda a,n:words.append(tree.subroot(a,n)),lambda i:None,lambda a,b:None)
    return b''.join(words)


def verify_views(certificate,rows,wire):
    records={}
    for row in rows:
        value=tuple(row);require(records.setdefault(value[0],value)==value,'conflicting held historical native views')
    rows=records;ids=sorted(rows)
    require(ids and ids[0]>=0 and ids[-1]<=certificate.epochs and type(wire) is bytes and len(wire)%32==0,'invalid old view packet')
    material=iter(wire[i:i+32] for i in range(0,len(wire),32))
    def hidden(a,n):
        h=next(material,None);require(h is not None,'missing public-revision sibling');return h
    root=visit(certificate.epochs+1,[(i,i+1) for i in ids],hidden,lambda i:public_leaf(*rows[i]),TreeHash.join)
    require(root==certificate.views and next(material,None) is None,'original historical BI/BG2 root disagreement')


def extend(trust,images,parent_journals,previous,old_frontier,epochs,rows):
    """Produce the actual guest input by visiting only the new public issuance rows and the three saved frontiers."""
    old=previous.epochs;require(0<old<epochs<1<<trust.bits and previous.binding==trust_digest(trust,images),'invalid earlier view certificate')
    require(len(old_frontier)==32*(2*old.bit_count()+(old+1).bit_count()),'incomplete retained native frontiers')
    at=0
    def restore(n):
        nonlocal at
        h=n.bit_count();cells=[old_frontier[i:i+32] for i in range(at,at+32*h,32)];at+=32*h
        tree=Directory(TreeHash,False);tree.count=n
        tree.peaks=[cells.pop() if n>>i&1 else None for i in range(n.bit_length())];return tree
    a,b,c=restore(old),restore(old),restore(old+1)
    require(pair_root(a.root(),b.root())==previous.original_histories and c.root()==previous.views,'different certified prior views')
    data=bytearray(b'DYinput1'+bytes.fromhex(APPROVED))
    for k,j in zip(('ordinary','grouped'),parent_journals,strict=True):data.extend(bytes.fromhex(images[k])+pack('>I',len(j))+j)
    data.extend(b'\1'+previous.wire()+old_frontier);p=trust.rules();n=previous.n;new=old;raw=previous.raw
    for x,y in rows:
        new+=1;require(y.index==new<=epochs and x.size>n,'new issuer slices must be consecutive')
        native=payload(x,y);n=x.size;raw=x.raw;a.append_leaf(bi.record(p,new,x,y.cut.continuation))
        b.append_leaf(bg.issued_leaf(p,new,y.root,y.cut));c.append_leaf(public_leaf(new,n,raw,x.mapping,y.root))
        if new<epochs:data.extend(native)
    require(new==epochs and a.root()==parent_journals[0][-32:] and b.root()==parent_journals[1][-32:],'wrong new original histories')
    state=Certificate(previous.binding,epochs,n,raw,c.root(),pair_root(a.root(),b.root()))
    return bytes(data),state,peaks(a)+peaks(b)+peaks(c)
