"""Use certified retrospective raw roots for chronology and the genuine native directory for key-range completeness."""

from pathlib import Path
from tempfile import TemporaryDirectory

from check_derived_source_cut import unpack
from check_extended_source_queries import native as native_body
from check_shared_window_service import wanted
from check_source_cut_suffix import native
from check_source_cut_transport import restore
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
from packed_digit_runs import require
import rank_batch_service as binary
import shared_issuance_cover as issued
import shared_window_inputs as raw
from shared_window_service import checked_requests,release,verify as group_read
import source_cut_batch as batch
from source_cut_query_service import authorities
from vindex_history import uint


def _substitute(kind,queries,views):
    result=[]
    for i,_,_,key,lo,hi,last,aux in queries:
        size,h,_=release(kind,views[i])
        result.append([i,size,h,key,lo,hi,last,aux])
    return result


def _heads(kind,views):
    heads={0:TreeHash.empty}
    for v in views.values():
        n,h,_=release(kind,v)
        require(heads.setdefault(n,h)==h,'conflicting native raw heads')
    return heads


def _inner_path(kind,body):
    return caps.decode(body)[1] if kind=='ordinary' else body[1]


def prepare(s,kind,qs):
    epochs=sorted({q[0] for q in qs});views={i:s.views[kind][i] for i in epochs}
    native=native_body(s,kind,_substitute(kind,qs,views))[3]
    path=s.catalogues[kind].prove(epochs)
    return native,(None if _inner_path(kind,native)==path else path),views


def disclosures(s,kind,queries,views,all_rows,indices):
    pins=checked_requests(kind,queries,s.sources[kind],views);wanted_cuts=sorted(pins)
    heads=_heads(kind,views);entries=[]
    for i in indices:
        v=all_rows[i];p=wanted_cuts.index(v.size)
        require(v.size not in heads and v.raw==pins[v.size],'redundant or incorrect cutoff selection')
        heads[v.size]=v.raw;entries.append([i,p,v.epoch,v.chain])
    payloads=dict(item for hits in wanted(s,queries) for item in hits)
    links=raw.produce(s.tree,pins,heads,payloads)
    return [entries,batch.expose(all_rows,indices) if indices else b'',links]


def read(trust,images,host,notes,kind,queries,wire):
    require(kind in ('ordinary','grouped'),'a native directory is required')
    tag,cert,signature,prior,body,opening,extra=unpack(wire)
    if tag==b'BNpins01':
        child,_,_,original=authorities(trust,images,host,notes,kind,cert,signature,prior)
    else:
        require(tag==b'BCpins01' and prior==b'' and type(cert) is bytes,'unrecognized direct native receipt')
        with TemporaryDirectory() as folder:
            path=Path(folder)/'native';path.write_bytes(restore(cert))
            j=verified_journal(host,images[kind],path)
        original=native(kind,trust,images[kind],j,signature,notes);child=None
    path=_inner_path(kind,body) if opening is None else opening
    views=issued.verify(original,sorted({q[0] for q in queries}),path)
    pins=checked_requests(kind,queries,original,views);positions=sorted(pins)
    heads=_heads(kind,views);entries,branch,links=extra
    ids=[];sizes=[];rows=[]
    for i,index,epoch,chain in entries:
        require(uint(index) and index<len(positions),'unknown requested raw root')
        t=positions[index];require(t not in heads,'duplicate native raw pin')
        v=batch.Cut(t,epoch,chain,pins[t]);heads[t]=v.raw
        ids.append(i);sizes.append(t);rows.append(v)
    if rows:
        require(child is not None,'no licensed retrospective cut source')
        batch.read(trust.raw_image,trust.policy,sizes,child,ids,rows,branch)
    else:require(branch==b'','unused retrospective source proof')
    normalized=_substitute(kind,queries,views)
    answers=tuple(binary.read(original,normalized,body)[0] if kind=='ordinary' else group_read(kind,original,normalized,body))
    payloads={}
    for hits in answers:
        for p,v in hits:require(payloads.setdefault(p,v)==v,'inconsistent returned original bytes')
    raw.verify(pins,heads,payloads,links)
    return answers
