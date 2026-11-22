"""Historical raw-checkpoint queries from the exact original cumulative mapper and an authenticated index."""

from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import alphabetic_source as source
from ct_balance_log import route
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
import external_prefix_caps as caps
from fork_checkpoint import source_journal
from hashlib import sha256
from monotone_graph import Reader
from packed_digit_runs import require
import rank_envelope_batch as rank
from vindex_history import digest,uint


@dataclass(frozen=True)
class Approved:
    size:int
    epochs:int
    chain:bytes
    raw:bytes
    keys:int
    regular:bytes
    weighted:object
    signed_size:int
    signed_root:bytes


def endpoints(trust,claim,signed,notes):
    r=Reader(claim)
    tag=r.take(8)
    require(tag in (b"ASclaim1",b"ASclaim2") and r.take(32)==trust.policy and trust.parts[2]==2,
            "wrong normalized source program or policy")
    n,e,chain,root,keys,regular=r.number(8),r.number(4),r.take(32),r.take(32),r.number(8),r.take(32)
    weighted=r.take(32) if tag==b"ASclaim2" else None
    count=r.number(1)
    require(1<=count<=2 and 0<e<trust.rules().stride and e<=n,"invalid mapper authority or horizon")
    ids=[(r.take(32),r.take(32)) for _ in range(count)]
    r.done()
    require((trust.raw_image,sha256(source_journal(trust.policy,n,e,chain)).digest()) in ids,
            "different authenticated cumulative mapper transcript")
    if type(signed) is list and len(signed)==2:
        from shared_window_genesis_head import read_digest
        size,raw=read_digest(trust.origin,n,root,signed,notes)
    else:
        size,raw=signed_link(trust.origin,signed,SimpleNamespace(size=n,raw=root),notes)
    return Approved(n,e,chain,root,keys,regular,weighted,size,raw)


def jobs(requests,n,root):
    q={}
    pins={n:root}
    for size,raw,k,lo,hi,last in requests:
        require(uint(size) and size<=n and digest(raw) and pins.setdefault(size,raw)==raw and
                type(k) is bytes and uint(lo) and uint(hi) and lo<=hi<=size and type(last) is bool,
                "different original raw window")
        q.setdefault(route(k).to_bytes(32,"big"),[]).append((size,lo,hi,last))
    return q,pins


def build(archive,tree,rows,requests,*,weighted=False):
    q,pins=jobs(requests,archive.size,archive.raw)
    edge,body,_=source.build_proof(tree.at(archive.size),rows,archive,q,pins,rank.Tariff(),weighted)
    return [b"ARraw002" if weighted else b"ARraw001",edge,body]


def read(approved,requests,packet):
    require(type(packet) is list and len(packet)==3 and packet[0] in (b"ARraw001",b"ARraw002"),
            "invalid mapper-only keyed window")
    q,pins=jobs(requests,approved.size,approved.raw)
    weighted=packet[0]==b"ARraw002"
    root=approved.weighted if weighted else approved.regular
    require(digest(root),"unavailable approved key layout")
    answers,stats=source.read_proof(approved.size,approved.keys,root,q,pins,packet[1],packet[2],weighted)
    return tuple(answers[route(k).to_bytes(32,"big"),n,l,h,last] for n,_,k,l,h,last in requests),stats


def cold(trust,approved_image,host,notes,requests,context,packet):
    v=caps.decode(context)
    require(type(v) is list and len(v)==2 and type(v[0]) is bytes,"missing source certificate")
    with TemporaryDirectory() as tmp:
        f=Path(tmp)/"source.receipt"
        f.write_bytes(v[0])
        claim=verified_journal(host,approved_image,f)
    return read(endpoints(trust,claim,v[1],notes),requests,packet)


def original_frames(archive,requests):
    """Use the already issued native mapper alone; open group lists only where they can change a requested answer."""
    from bisect import bisect_left
    from collections import defaultdict
    import rank_source_windows as native
    positions=defaultdict(list)
    wanted={q[2] for q in requests}
    for i,names in enumerate(archive.labels[:len(archive.raw)]):
        for name in set(names)&wanted:
            positions[name].append(i)
    intervals=[]
    for n,raw,key,lo,hi,last in requests:
        ps=positions[key]
        j=bisect_left(ps,hi)-1
        start=ps[j] if last and j>=0 and ps[j]>=lo else lo
        intervals.append((start,hi))
    need=rank.Windows(intervals)
    views=archive.views["ordinary"]
    chosen=[i for i in range(1,len(views)) if need.count(views[i-1].size,views[i].size)]
    return native.build(archive,[[0,*r,None] for r in requests],frame_ids=chosen)


def read_original_frames(trust,host,notes,requests,context,packet):
    import shared_manifest_source as original
    import shared_window_genesis_head as origin
    import rank_source_windows as native
    v=caps.decode(context)
    require(type(v) is list and len(v)==2 and type(v[0]) is bytes,"invalid original mapper receipt")
    with TemporaryDirectory() as tmp:
        f=Path(tmp)/"original.receipt"
        f.write_bytes(v[0])
        source=original.authenticate(trust,f,host)
    return native._read("raw",source,[[0,*q,None] for q in requests],packet,
                        lambda n,h:origin.read_digest(trust.origin,n,h,v[1],notes))
