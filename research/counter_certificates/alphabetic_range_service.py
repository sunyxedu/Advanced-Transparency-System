"""Certified time ranges of original posting groups share one authenticated issuer history and body pool."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory

import alphabetic_source as source
import mapper_directory_service as mapper
from ct_balance_log import route
from ct_cold_disclosure import TreeHash,visit
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
from monotone_graph import Reader,field
from packed_digit_runs import require
import rank_envelope_batch as ranks
import rank_inferred_batch as inferred
from rank_page_cover import Directory
from rank_source_windows import original_queries
import shared_issuance_cover as issued
from shared_window_service import checked_requests
from vindex_history import digest,uint


@dataclass(frozen=True)
class Span:
    first:int
    last:int
    lo:int
    hi:int
    keys:int
    regular:bytes
    weighted:bytes

    def wire(self):
        require(0<=self.first<self.last<1<<32 and 0<=self.lo<self.hi<1<<64 and
                self.last-self.first<=self.hi-self.lo and uint(self.keys) and
                digest(self.regular) and digest(self.weighted),"invalid source range geometry")
        return pack(">IIQQQ",self.first,self.last,self.lo,self.hi,self.keys)+self.regular+self.weighted

    @classmethod
    def parse(cls,r):
        return cls(r.number(4),r.number(4),r.number(8),r.number(8),r.number(8),r.take(32),r.take(32))

    def leaf(self):
        return TreeHash.leaf(b"ARview01"+self.wire())


class Publisher:
    def __init__(self,archives):
        require(archives,"empty source cover")
        self.archives=tuple(archives)
        self.spans=[]
        self.table=Directory(TreeHash,True)
        self.journals=[]
        self.policy=archives[0].policy
        end,size,chain=0,0,sha256(b"CPCHAIN0").digest()
        for a in archives:
            require(a.policy==self.policy and (a.first,a.base,a.entering_chain)==(end,size,chain),"unconnected source range")
            end,size,chain=a.stop,a.size,a.chain
            span=Span(a.first,end,a.base,size,len(a.keys),a.directory.root(),source.weighted_keys.root(a.weighted))
            self.table.append_leaf(span.leaf())
            self.spans.append(span)
            self.journals.append(a.range_claim())
        self.epochs,self.size,self.chain,self.raw=end,size,chain,archives[-1].raw

    def job(self,image,originals,*,headers=None,prefix=None):
        require(digest(image) and 1<=len(originals)<=2,"missing authenticated source assumptions")
        ids=b"".join(i+sha256(j).digest() for i,j in originals)
        which=b"3" if prefix is not None else b"2" if headers is not None else b"1"
        job=(b"ARfuse0"+which+self.policy+image+self.raw+bytes([len(originals)])+b"".join(i+field(j) for i,j in originals)
             +pack(">I",len(self.journals)))
        offset=0
        if prefix is not None:
            previous_image,previous_claim,old_peaks=prefix
            first=self.archives[0]
            require(headers is not None and len(self.spans)>=2 and digest(previous_image) and
                    previous_claim[:40]==b"ASclaim2"+self.policy and len(old_peaks)==first.size.bit_count(),
                    "missing normalized prefix or its original raw frontier")
            job+=previous_image+field(previous_claim)+b"".join(old_peaks)
            offset=first.stop
        job+=b"".join(field(j) for j in self.journals[int(prefix is not None):])
        if headers is not None:
            require(len(headers)==self.epochs-offset,"different raw-source header calendar")
            job+=b"".join(pack(">II",h.count,h.groups)+h.names+b"".join(h.tiles) for h in headers)
        expected=(b"ARcover"+which+image+(previous_image if prefix is not None else b"")+self.policy+pack(">QI",self.size,self.epochs)+self.chain+self.raw
                  +pack(">Q",len(self.spans))+self.table.root()+bytes([len(originals)])+ids)
        return job,expected

    def opening(self,indices):
        if not indices:
            return b""
        out=bytearray(b"".join(self.spans[i].wire() for i in indices))
        cut=self.table.at(len(self.spans))
        visit(cut.n,[(i,i+1) for i in indices],lambda a,w:out.extend(cut.subroot(a,w)),lambda _:None,lambda a,b:None)
        return bytes(out)


def open_views(n,root,indices,packet):
    require(type(indices) is list and indices==sorted(set(indices)) and all(uint(i) and i<n for i in indices),
            "wrong source catalogue positions")
    r=Reader(packet)
    spans={i:Span.parse(r) for i in indices}
    if spans:
        actual=visit(n,[(i,i+1) for i in indices],lambda a,w:r.take(32),lambda i:spans[i].leaf(),TreeHash.join)
        require(actual==root,"different source range catalogue")
    r.done()
    return spans


def choose(archive,q,pins):
    """An occupied latest position only requires membership there and completeness through the right endpoint."""
    chosen={}
    claimed={}
    for key,windows in q.items():
        k=int.from_bytes(key,"big")
        roots=[a.roots[k] for a in archive.archives if k in a.roots]
        points=ranks.batch_positions(roots,windows)
        scope=ranks.Demand(windows,points,pins).windows
        chosen[k]=[i for i,s in enumerate(archive.spans) if scope.count(s.lo,s.hi)]
        claimed[key]=points
    return chosen,claimed


def build(s,archive,kind,requests,*,weighted=False):
    qs,pins=(mapper.jobs(requests,archive.size,archive.raw) if kind=="mapper"
             else original_queries(requests,archive.size,archive.raw))
    by_key,wanted=choose(archive,qs,pins)
    indices=sorted({i for rows in by_key.values() for i in rows})
    order=sorted(by_key)
    forests={key:[archive.archives[i].roots[k] for i in by_key[k] if k in archive.archives[i].roots]
             for key in qs for k in (int.from_bytes(key,"big"),)}
    rows=[]
    for i in indices:
        names=[k for k in order if i in by_key[k]]
        mask=bytearray((len(order)+7)//8)
        for j,k in enumerate(order):
            if i in by_key[k]:
                mask[j//8]|=1<<(j%8)
        rows.append([bytes(mask),archive.archives[i].opening(names,weighted=weighted)])
    body,stats=inferred.encode(s.tree.at(archive.size),forests,qs,wanted,pins,s.raw,derive_roots=True,bulk=True)
    original=(b"" if kind=="mapper" else s.catalogues[kind].prove(sorted({q[0] for q in requests})))
    return [b"ARquery2" if weighted else b"ARquery1",original,indices,archive.opening(indices),rows,body],stats


def _common(journal,range_image,prefix_image):
    tag=journal[:8]
    require(tag in (b"ARcover1",b"ARcover2",b"ARcover3") and journal[8:40]==bytes.fromhex(range_image),
            "wrong range evaluator or combined statement")
    if tag==b"ARcover3":
        require(prefix_image is not None and journal[40:72]==bytes.fromhex(prefix_image),
                "unapproved prefix index program")
        return b"ASclaim1"+journal[72:]
    return b"ASclaim1"+journal[40:]


def bind_source(kind,trust,range_image,prior_image,prior,journal,signed,notes,*,prefix_image=None):
    common=_common(journal,range_image,prefix_image)
    if kind=="mapper":
        require(journal[:8] in (b"ARcover2",b"ARcover3") and prior==b"" and prior_image==trust.raw_image.hex(),
                "bare mapper needs the full authenticated raw-tile relation")
        return mapper.endpoints(trust,common,signed,notes)
    # The common endpoint, root/count and prior-claim fields have the source ABI.
    return source.join_claims(kind,trust,prior_image,prior,common,signed,notes)


def read(kind,context,requests,packet):
    require(type(packet) is list and len(packet)==6 and packet[0] in (b"ARquery1",b"ARquery2"),"invalid range query")
    tag,old,ids,proof,rows,body=packet
    if kind=="mapper":
        require(type(context) is mapper.Approved and old==b"","wrong closure of bare semantic ranges")
        qs,pins=mapper.jobs(requests,context.size,context.raw)
        lookups=requests
        count,root=context.keys,context.regular
    else:
        v=issued.verify(context.native,sorted({q[0] for q in requests}),old)
        checked_requests(kind,requests,context.native,v)
        qs,pins=original_queries(requests,context.size,context.raw)
        lookups=[r[1:-1] for r in requests]
        count,root=context.count,context.directory
    spans=open_views(count,root,ids,proof)
    require(type(rows) is list and len(rows)==len(spans),"incomplete range directory")
    order=sorted(int.from_bytes(key,"big") for key in qs)
    intervals={k:[] for k in order}
    positive={k:[] for k in order}
    binders=[]
    weighted=tag==b"ARquery2"
    for i,row in zip(ids,rows,strict=True):
        require(type(row) is list and len(row)==2,"unknown range query column")
        mask,opening=row
        require(type(mask) is bytes and len(mask)==(len(order)+7)//8 and
                (not len(order)%8 or mask[-1]<1<<(len(order)%8)),"incorrect range-key selector")
        names=[k for j,k in enumerate(order) if mask[j//8]>>(j%8)&1]
        require(names,"unrequested range column")
        s=spans[i]
        found,bind=source.directory_read(s.keys,s.weighted if weighted else s.regular,names,opening,weighted=weighted)
        for k in names:
            intervals[k].append((s.lo,s.hi))
        for k in found:
            positive[k].append(i)
        binders.append((found,bind))
    def bind(derived):
        cursor={k:0 for k in order}
        for (found,check),i in zip(binders,ids,strict=True):
            local={}
            for k in found:
                key=k.to_bytes(32,"big")
                ref=derived[key][cursor[k]]
                cursor[k]+=1
                require(spans[i].lo<=ref.first<=ref.last<spans[i].hi,"group outside its certified time range")
                local[key]=[ref]
            check(local)
    roots={k.to_bytes(32,"big"):[None]*len(p) for k,p in positive.items()}
    answers,stats=inferred.read(context.size,roots,qs,pins,body,bind_roots=bind)
    cover={k:ranks.Windows(v) for k,v in intervals.items()}
    result=[]
    for n,_,name,lo,hi,last in lookups:
        k=route(name)
        ans=answers[k.to_bytes(32,"big"),n,lo,hi,last]
        start=ans[-1][0] if last and ans else lo
        require(cover[k].count(start,hi)==hi-start,"unchecked original source range could change this answer")
        result.append(ans)
    return tuple(result),stats


def cold(kind,trust,fused_image,range_image,prior_image,host,notes,requests,context,packet,*,prefix_image=None):
    parts=caps.decode(context)
    require(type(parts) is list and len(parts)==3 and type(parts[0]) is bytes,"missing range provenance")
    receipt,prior,signed=parts
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/"ranges.receipt"
        path.write_bytes(receipt)
        claim=verified_journal(host,fused_image,path)
    common=_common(claim,range_image,prefix_image)
    if prior[:8]==b"ASold001":
        prior=source.expand_claim(kind,trust,requests,prior,common)
    return read(kind,bind_source(kind,trust,range_image,prior_image,prior,claim,signed,notes,prefix_image=prefix_image),requests,packet)
