"""Verify many old application windows with one certified ordered source snapshot and the original raw heads."""

from bisect import bisect_left
from pathlib import Path
from tempfile import TemporaryDirectory

from alphabetic_source import expand_endpoint
from ct_balance_log import route
from ct_semantic_index import verified_journal
import compact_snapshot_hash as compact
import external_prefix_caps as caps
import flat_sorted_source as flat
from monotone_graph import Reader
from packed_digit_runs import require
import rank_envelope_batch as ranks
from rfc_catalog_query import verify_inclusion
import shared_issuance_cover as issued
from shared_window_service import checked_requests,release
import snapshot_hash_archive as index
from vindex_history import digest,uint


def choose(cuts,requests,mode):
    if mode=='latest':
        return len(cuts)-1
    require(mode in ('window','raw'),"unknown historical snapshot policy")
    field=5 if mode=='window' else 1
    bound=max((q[field] for q in requests if q[4]<q[5]),default=0)
    return bisect_left([c.size for c in cuts],bound)


def parameters(kind,native,views,requests,size,raw):
    asserted=checked_requests(kind,requests,native,views)
    seen={size:raw}
    for v in views.values():
        n,h,_=release(kind,v)
        require(seen.setdefault(n,h)==h,"inconsistent source publication")
    pins={size:raw}
    for n,h in asserted.items():
        if n in seen:
            require(seen[n]==h,"different separately authenticated raw release")
        else:
            pins[n]=h
    # Empty windows do not depend on the source index at that time.
    return [(route(k),lo,hi,last) if lo<hi else (route(k),0,0,last) for _,_,_,k,lo,hi,last,_ in requests],pins


def build(s,material,archive,kind,requests,*,mode="window",compact_proof=True):
    cover=choose(material.cuts,requests,mode)
    ids=sorted({cover}|{q[0] for q in requests})
    v={i:s.views[kind][i] for i in ids}
    last=material.cuts[-1]
    normalized,pins=parameters(kind,s.sources[kind],v,requests,last.size,last.raw)
    cut=material.cuts[cover]
    snapshot=archive.snapshot(cover)
    require((snapshot.head.count,snapshot.head.digest)==(cut.count,cut.digest),"different historical native archive")
    rows=snapshot.prove(normalized,s.raw)
    if compact_proof:
        rows=compact.compact(snapshot.head,normalized,rows)
    branch=[] if cover in (0,last.epoch) else [cut.count,cut.digest,list(material.opening(cover)[1])]
    raw=bytearray()
    ranks._raw_packet(s.tree.at(last.size),ranks._params(last.size,pins),(),pins,raw)
    result=[b"BQcovers",cover,branch,s.catalogues[kind].prove(ids),bytes(raw),rows]
    pages=getattr(snapshot,'reads',None)
    joins=getattr(snapshot,'hashes',getattr(snapshot,'reconstruction_joins',None))
    return result,dict(rehashed=joins,old_pages=len(pages) if pages is not None else None)


def read(approved,requests,packet):
    require(type(packet) is list and len(packet)==6 and packet[0]==b"BQcovers","wrong flat window cover")
    _,cover,branch,native,links,rows=packet
    end=approved.anchor.last
    require(uint(cover) and cover<=end.epoch and type(branch) is list,"unknown flat source cut")
    views,clocks=issued.verify_with_clocks(approved.native,sorted({cover}|{r[0] for r in requests}),native)
    normalized,pins=parameters(approved.kind,approved.native,views,requests,end.size,end.raw)
    n,h,_=release(approved.kind,views[cover])
    if cover in (0,end.epoch):
        require(not branch,"extra terminal or genesis opening")
        cut=flat.GENESIS if not cover else end
    else:
        require(len(branch)==3 and uint(branch[0]) and digest(branch[1]) and type(branch[2]) is list,
                "missing historical flat root")
        cut=flat.Cut(cover,n,h,clocks[cover],branch[0],branch[1])
        verify_inclusion(end.epoch,cover-1,cut.leaf(),approved.anchor.catalogue,tuple(branch[2]))
    require((cut.size,cut.raw,cut.chain)==(n,h,clocks[cover]),"different original source/flat view")
    r=Reader(links)
    ranks._read_raw(end.size,ranks._params(end.size,pins),(),pins,{},r)
    r.done()
    return index.read(cut,normalized,rows)


def cold(kind,trust,flat_image,native_image,host,notes,requests,context,packet):
    value=caps.decode(context)
    require(type(value) is list and len(value)==3 and type(value[0]) is bytes and type(value[1]) is bytes,
            "wrong flat window source envelope")
    receipt,prior,signed=value
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/"source.receipt"
        path.write_bytes(receipt)
        claim=verified_journal(host,flat_image,path)
    endpoint=flat.Anchor.parse(claim).last
    if prior[:8]==b"ASold001":
        prior=expand_endpoint(kind,trust,requests,prior,endpoint.size,endpoint.epoch,endpoint.chain,endpoint.raw)
    approved=flat.bind(kind,trust,native_image,prior,claim,signed,notes)
    return read(approved,requests,packet)
