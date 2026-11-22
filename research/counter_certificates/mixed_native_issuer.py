"""Cut an original BI/BG2 issuance at an earlier version, without requiring an additional sorting authority."""

from collections import defaultdict

from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import mixed_earlier_cover as mixed
import mixed_source_frames as frame
from monotone_graph import Reader
from packed_digit_runs import require
import rank_envelope_batch as ranks
import shared_issuance_cover as issued
import shared_window_service as windows
import snapshot_window_service as flat
from vindex_history import uint


def earlier_bands(early):
    bykey=defaultdict(set)
    for key,a,b,last in early:bykey[key].add((a,b,last))
    return [(key,min(a for a,b,last in spans),max(b for a,b,last in spans),len(spans)==1 and next(iter(spans))[2])
            for key,spans in sorted(bykey.items())]


def prefix_open(s,kind,qs,first,earlier):
    names={route(q[3]):q[3] for q in qs};archive=s.ordinary if kind=='ordinary' else s.grouped
    maker=windows.Prover(kind,s.sources[kind],archive,s.views[kind],s.catalogues[kind],s.tree,s.raw,s.labels)
    return [maker.band(first,names[k],a,b,last)[-1] for k,a,b,last in earlier_bands(earlier)]


def prefix_read(kind,qs,src,views,first,earlier,bands):
    descriptor=earlier_bands(earlier);require(type(bands) is list and len(bands)==len(descriptor),'missing earlier native key proof')
    names={route(q[3]):q[3] for q in qs};store={};size,h,aux=windows.release(kind,views[first])
    for (k,a,b,last),body in zip(descriptor,bands,strict=True):
        returned=windows.native_read(kind,src,views,first,[first,size,h,names[k],a,b,last,aux],body)
        begin=returned[0][0] if last and returned else a;store[k]=windows.Coverage([(begin,b,returned)])
    return [store[k].answer(a,b,last) for k,a,b,last in earlier]


def build(m,kind,qs,first):
    s=m.s;end=m.frames.cuts[-1];cut=m.frames.cuts[first];ids=sorted({first,end.epoch}|{q[0] for q in qs})
    src=s.sources[kind];views={i:s.views[kind][i] for i in ids};norm,pins=flat.parameters(kind,src,views,qs,end.size,end.raw)
    rows=sorted(v for slab in m.frames.records[first:] for v in slab);early,_,_=mixed.partition(norm,rows,cut.size)
    bands=prefix_open(s,kind,qs,first,early)
    links=bytearray();points=list(range(cut.size,end.size));ranks._raw_packet(s.tree.at(end.size),ranks._params(end.size,pins),points,pins,links)
    return [b'MXissue1',first,s.catalogues[kind].prove(ids),bytes(links),[b.size-a.size for a,b in zip(m.frames.cuts[first:-1],m.frames.cuts[first+1:],strict=True)],list(s.raw[cut.size:end.size]),bands]


def read(s,kind,qs,src,packet):
    require(type(packet) is list and len(packet)==7 and packet[0]==b'MXissue1','invalid original issuer suffix')
    _,first,paths,links,sizes,raw,bands=packet;end=src[1].index
    require(uint(first) and first<end and len(sizes)==end-first,'disconnected issuer suffix')
    ids=sorted({first,end}|{q[0] for q in qs});v,clocks=issued.verify_with_clocks(src,ids,paths)
    c,old_raw,old_aux=windows.release(kind,v[first]);n,now,_=windows.release(kind,v[end]);norm,pins=flat.parameters(kind,src,v,qs,n,now)
    require(type(raw) is list and len(raw)==n-c and all(type(row) is bytes for row in raw),'incomplete suffix input')
    points=list(range(c,n));hashes={p:TreeHash.leaf(r) for p,r in zip(points,raw,strict=True)};r=Reader(links)
    ranks._read_raw(n,ranks._params(n,pins),points,pins,hashes,r);r.done()
    rows,chain,_=frame.derive(s,c,raw,sizes,clocks[first],first,None,hashes);require(chain==clocks[end],'proposed suffix differs from actual original mapper')
    early,uses,late=mixed.partition(norm,rows,c);before=prefix_read(kind,qs,src,v,first,early,bands)
    return tuple((before[i] if i is not None else ())+tuple((p,raw[p-c]) for p in tail) for i,tail in zip(uses,late,strict=True))
