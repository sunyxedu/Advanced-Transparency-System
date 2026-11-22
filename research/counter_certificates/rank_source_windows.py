"""Open both the bare original cumulative mapper and historical windows from the same native frontiers."""

from collections import defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory

import checkpoint_manifest as manifest
from compact_manifest_projection import Pool, get_keys, natural, put_keys
from ct_balance_log import route
from ct_semantic_index import varint
import external_prefix_caps as caps
from monotone_graph import Reader
from packed_digit_runs import require
import rank_envelope_batch as joint
import rank_inferred_batch as inferred
from rfc_source_batch import aligned_widths
import shared_manifest_source as source
from shared_window_service import checked_requests
from vindex_history import digest, uint


def original_queries(reqs, n, cover):
    require(digest(cover),"missing original covering root")
    qs=defaultdict(list)
    pins={n:cover}
    for _,size,raw,key,lo,hi,last,_ in reqs:
        require(uint(size) and size<=n and digest(raw) and pins.setdefault(size,raw)==raw,"incompatible original raw pins")
        qs[route(key).to_bytes(32,"big")].append((size,lo,hi,last))
    return qs,pins


def tiles(frames):
    result=[]
    for start,stop,_ in frames:
        for width in aligned_widths(start,stop):
            result.append((start,width))
            start+=width
    return result


def build(archive,requests,tariff=joint.Tariff(),*,strategy="best"):
    states=archive.views["ordinary"]
    n=states[-1].size
    qs,pins=original_queries(requests,n,states[-1].raw)
    public=[route(k) for k in sorted({r[3] for r in requests})]
    pool=Pool(public,{}, {})
    rows,forests=[],defaultdict(list)
    header=bytearray()
    for a,b in zip(states,states[1:]):
        lo,hi=a.size,b.size
        m,handles=manifest.make(archive.trust.policy,lo,archive.raw[lo:hi],archive.labels[lo:hi])
        order=[k for k,_ in m.rows]
        rows.append((lo,hi,order))
        header.extend(varint(hi-lo)+varint(len(order))+put_keys(pool,order))
        for key,node in handles:
            wire=key.to_bytes(32,"big")
            forests[wire].append(node)
            qs.setdefault(wire,[])
    known=defaultdict(list)
    for p,names in enumerate(archive.labels[:n]):
        for name in set(names):
            known[route(name).to_bytes(32,"big")].append(p)
    claimed={}
    for key,windows in qs.items():
        wanted=set()
        for _,lo,hi,last in windows:
            hit=[p for p in known[key] if lo<=p<hi]
            wanted.update(hit[-1:] if last else hit)
        claimed[key]=tuple(sorted(wanted))
        forests.setdefault(key,[])
    ends=tuple(a+w for a,w in tiles(rows))
    proof,stats=inferred.encode(archive.tree.at(n),forests,qs,claimed,pins,archive.raw,tariff,
                                 derive_roots=True,extra_cuts=ends,strategy=strategy)
    need_cover=not any(r[1]==n for r in requests)
    return [b"RBcarry1", bytes(header), states[-1].raw if need_cover else None, proof], dict(stats,layout=len(header))


def read(kind,carry,signed,requests,packet,notes=None):
    require(kind in ("ordinary","grouped") and type(packet) is list and len(packet)==4 and packet[0]==b"RBcarry1",
            "wrong original cumulative window certificate")
    _,header,cover,proof=packet
    trust,n=carry.trust,carry.size
    if any(r[1]==n for r in requests):
        require(cover is None,"redundant original pin")
        cover=next(r[2] for r in requests if r[1]==n)
    qs,pins=original_queries(requests,n,cover)
    pool=Pool([route(k) for k in sorted({r[3] for r in requests})],{}, {})
    reader=Reader(header)
    counts=defaultdict(int)
    frames=[]
    base=total=0
    for _ in range(carry.epochs):
        length,terms=natural(reader),natural(reader)
        total+=terms
        require(0<length<=1<<20 and base+length<=n and total<=len(proof),"wrong cumulative frame geometry")
        keys=get_keys(pool,terms,reader)
        require(len(keys)==len(set(keys)),"repeated original frame key")
        frames.append((base,base+length,keys))
        base+=length
        for k in keys:
            key=k.to_bytes(32,"big")
            counts[key]+=1
            qs.setdefault(key,[])
    reader.done()
    require(base==n,"incomplete original release calendar")
    required=tiles(frames)
    needed=set(required)
    actual_hashes={}
    def observe(a,w,h):
        if (a,w) in needed:
            actual_hashes[a,w]=h
    def bind(derived):
        require(actual_hashes.keys()==needed,"missing aligned original subtree")
        cursor=defaultdict(int)
        manifests=[]
        for start,stop,keys in frames:
            pos=start
            roots=[]
            for width in aligned_widths(start,stop):
                roots.append(actual_hashes[pos,width])
                pos+=width
            rows=[]
            for key in keys:
                wire=key.to_bytes(32,"big")
                ref=derived[wire][cursor[key]]
                cursor[key]+=1
                require(start<=ref.first<=ref.last<stop,"occurrence outside original application release")
                rows.append((key,ref))
            manifests.append(manifest.Manifest(trust.policy,start,stop-start,tuple(roots),tuple(rows)))
        checked=source.open_frames(carry,manifests,signed,notes)
        original=checked.binary if kind=="ordinary" else checked.grouped
        views=checked.binary_views if kind=="ordinary" else checked.grouped_views
        require(checked.binary_views[-1].raw==cover,"raw proof covers a different cumulative prefix")
        checked_requests(kind,requests,original,dict(enumerate(views)))
    answers,stats=inferred.read(n,{key:[None]*counts[key] for key in qs},qs,pins,proof,bind_roots=bind,
                                extra_cuts=tuple(a+w for a,w in required),observe_raw=observe)
    return tuple(answers[route(k).to_bytes(32,"big"),size,lo,hi,last] for _,size,_,k,lo,hi,last,_ in requests),stats


def cold(kind,trust,host,notes,requests,packet):
    v=caps.decode(packet)
    require(type(v) is list and len(v)==4 and v[0]==b"RCorig01" and type(v[1]) is bytes,
            "unknown bare-source cold envelope")
    with TemporaryDirectory() as d:
        path=Path(d)/"mapper.receipt"
        path.write_bytes(v[1])
        carry=source.authenticate(trust,path,host)
    return read(kind,carry,v[2],requests,v[3],notes)
