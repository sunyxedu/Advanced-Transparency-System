"""Verify original signed heads and keyed windows with one raw-mapper-bound incremental catalogue."""

from bisect import bisect_left
from pathlib import Path
from tempfile import TemporaryDirectory

from ct_balance_log import route
from ct_semantic_index import verified_journal
import compact_snapshot_hash as compact
import external_prefix_caps as caps
import flat_sorted_source as flat
from mapper_directory_service import jobs
from monotone_graph import Reader,field
from packed_digit_runs import require
import rank_envelope_batch as ranks
from rfc_catalog_query import verify_inclusion
from shared_window_genesis_head import read_digest
from snapshot_hash_archive import read as read_sorted


def job(step_image,edit_claim,raw_image,mapper_claim):
    return b'EBrawin1'+step_image+field(edit_claim)+raw_image+field(mapper_claim)


def state(trust,base,step,claim,signed,notes):
    r=Reader(claim)
    require(r.take(8)==b'EBraw001' and (r.take(32),r.take(32),r.take(32))==(base,step,trust.raw_image),
            'wrong raw source authorities')
    return projection(trust,r,signed,notes)


def projection(trust,r,signed,notes):
    require(r.take(32)==trust.policy and trust.parts[2]==2,'wrong cumulative mapper policy')
    end=flat.Cut.parse(r)
    catalogue=r.take(32)
    r.done()
    require(0<end.epoch<=end.size,'invalid raw source calendar')
    read_digest(trust.origin,end.size,end.raw,signed,notes)
    return end,catalogue


def parameters(requests,end):
    _,pins=jobs(requests,end.size,end.raw)
    query=[(route(key),lo,hi,last) if lo<hi else (route(key),0,0,last) for _,_,key,lo,hi,last in requests]
    horizon=max((hi for _,lo,hi,_ in query if lo<hi),default=0)
    return query,pins,horizon


def build(source,material,archive,requests):
    end=material.cuts[-1]
    q,pins,horizon=parameters(requests,end)
    cover=bisect_left([c.size for c in material.cuts],horizon)
    cut=material.cuts[cover]
    branch=[] if cover in (0,end.epoch) else [cut.wire(),list(material.opening(cover)[1])]
    proof=bytearray()
    ranks._raw_packet(source.tree.at(end.size),ranks._params(end.size,pins),(),pins,proof)
    packet=archive.snapshot(cover).prove(q,source.raw)
    return [b'EBquery1',cover,branch,bytes(proof),compact.compact(cut,q,packet)]


def read(end,catalogue,requests,packet):
    require(type(packet) is list and len(packet)==5 and packet[0]==b'EBquery1','wrong raw sorted query')
    _,epoch,branch,raw,body=packet
    require(type(epoch) is int and 0<=epoch<=end.epoch and type(branch) is list,'unproved historical epoch')
    if epoch in (0,end.epoch):
        require(branch==[],'unexpected terminal opening')
        cut=flat.GENESIS if not epoch else end
    else:
        require(len(branch)==2 and type(branch[1]) is list,'missing original occurrence cut')
        r=Reader(branch[0])
        cut=flat.Cut.parse(r)
        r.done()
        require(epoch==cut.epoch and cut.size<=end.size,'different old source cut')
        verify_inclusion(end.epoch,epoch-1,cut.leaf(),catalogue,tuple(branch[1]))
    q,pins,horizon=parameters(requests,end)
    require(horizon<=cut.size,'old source cut cannot cover the selected window')
    links=Reader(raw)
    ranks._read_raw(end.size,ranks._params(end.size,pins),(),pins,{},links)
    links.done()
    return read_sorted(cut,q,body)


def cold(trust,base,step,adapter,host,notes,requests,context,packet):
    v=caps.decode(context)
    require(type(v) is list and len(v)==2 and type(v[0]) is bytes,'wrong raw incremental context')
    with TemporaryDirectory() as tmp:
        receipt=Path(tmp)/'source.receipt'
        receipt.write_bytes(v[0])
        claim=verified_journal(host,adapter,receipt)
    end,root=state(trust,base,step,claim,v[1],notes)
    return read(end,root,requests,packet)
