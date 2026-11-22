"""Build/verify shared-window successor proofs, with original raw chronology and payloads shared across keys."""

from packed_digit_runs import require
import shared_chronology_evidence as raw
import shared_issuance_cover as issued
from shared_window_service import release
import snapshot_window_service as windows
import single_successor_service as legacy
from single_successor_index import read_key_batch
import extended_successor as chain


def prepare(s,a,kind,q):
    original=s.sources[kind]
    e=original[1].index
    ids=sorted({e,*(r[0] for r in q)})
    vs={i:s.views[kind][i] for i in ids}
    size,h,_=release(kind,vs[e])
    norm,pins=windows.parameters(kind,original,vs,q,size,h)
    asks=legacy.jobs(norm)
    positions={p for k,qs in asks.items() for p in chain.selected(a.by_key.get(k,()),qs)}
    proof,known=raw.produce(s.tree,pins,{v.size:v.raw for v in vs.values()} if kind=='ordinary' else
                            {v.cut.size:v.cut.raw for v in vs.values()},{p:s.raw[p] for p in positions})
    return chain.Instance(a,asks,size,known),[b'SCshare1',s.catalogues[kind].prove(ids),proof]


def read(approved,q,p):
    require(type(p) is list and len(p)==4 and p[0]==b'SCshare1' and approved.name=='per-key','different authenticated shared source')
    original=approved.native
    end=original.anchor.last
    ids=sorted({end.epoch,*(r[0] for r in q)})
    vs,clocks=issued.verify_with_clocks(original.native,ids,p[1])
    n,h,_=release(original.kind,vs[end.epoch])
    require((n,h,clocks[end.epoch])==(end.size,end.raw,end.chain),'different original source horizon')
    norm,pins=windows.parameters(original.kind,original.native,vs,q,n,h)
    asks=legacy.jobs(norm)
    known={release(original.kind,v)[0]:release(original.kind,v)[1] for v in vs.values()}
    if type(p[3]) is bytes:
        got=chain.read(approved.n,approved.keys,approved.vector,approved.terminals,asks,n,
                       lambda bodies:raw.verify(pins,known,bodies,p[2]),p[3])
    else:
        got,_=read_key_batch(approved.n,approved.keys,approved.vector,approved.terminals,asks,p[3],n)
        material={pos:v for answer in got.values() for pos,v in answer}
        raw.verify(pins,known,material,p[2])
    return tuple(got[k,a,b,f] for k,a,b,f in norm)
