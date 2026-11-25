"""Open both the bare original cumulative mapper and historical windows from the same native frontiers."""

from collections import defaultdict
from hashlib import sha256
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import checkpoint_manifest as manifest
from compact_manifest_projection import Pool, get_keys, natural, put_keys
from ct_balance_log import route
from ct_semantic_index import varint
import external_prefix_caps as caps
from detached_graph_read import signed_link
from monotone_graph import Reader
from packed_digit_runs import require
import rank_envelope_batch as joint
import rank_inferred_batch as inferred
from rfc_source_batch import aligned_widths,fold,push_aligned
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


def build(archive,requests,tariff=joint.Tariff(),*,strategy="best",bulk=True,early=True,cover_index=None,alternate_heads=(),frame_ids=None,
          frame_source=source.stored_frame,known_names=()):
    states=archive.views["ordinary"]
    if cover_index is not None:
        require(uint(cover_index) and cover_index<len(states),"unknown source cover")
        states=states[:cover_index+1]
    n=states[-1].size
    qs,pins=original_queries(requests,n,states[-1].raw)
    public=[route(k) for k in sorted({r[3] for r in requests}|set(known_names))]
    pool=Pool(public,{}, {})
    rows,forests=[],defaultdict(list)
    header=bytearray()
    through=max((r[0] for r in requests),default=0) if early else len(states)-1
    selected=set(range(1,through+1)) if frame_ids is None else set(frame_ids)
    if frame_ids is not None:
        require(all(uint(i) and 1<=i<len(states) for i in selected),"unknown original disclosure frame")
        mask=bytearray((len(states)+6)//8)
        for i in selected:
            mask[(i-1)//8]|=1<<((i-1)%8)
        header.extend(mask)
    for epoch,(a,b) in enumerate(zip(states,states[1:]),1):
        lo,hi=a.size,b.size
        frame,handles=frame_source(archive,epoch-1,lo,hi,rows=epoch in selected)
        order=[k for k,_ in handles]
        rows.append((lo,hi,order))
        header.extend(varint(hi-lo)+varint(frame.groups))
        if epoch not in selected:
            if frame.groups:
                header.extend(frame.names)
            continue
        header.extend(put_keys(pool,order))
        for key,node in handles:
            wire=key.to_bytes(32,"big")
            forests[wire].append(node)
            qs.setdefault(wire,[])
    claimed={}
    for key,windows in qs.items():
        forests.setdefault(key,[])
        claimed[key]=joint.batch_positions(forests[key],windows)
    ends=tuple(a+w for a,w in tiles(rows))
    proof,stats=inferred.encode(archive.tree.at(n),forests,qs,claimed,pins,archive.raw,tariff,
                                 derive_roots=True,extra_cuts=ends,strategy=strategy,bulk=bulk,alternate_heads=alternate_heads)
    need_cover=not any(r[1]==n for r in requests)
    tag=b"RBmask01" if frame_ids is not None else b"RBcarry2" if early else b"RBcarry1"
    return [tag,bytes(header),states[-1].raw if need_cover else None,proof],dict(
        stats,layout=len(header),expanded_epochs=len(selected))


def read(kind,carry,signed,requests,packet,notes=None,*,alternate_heads=(),known_names=(),observed=None):
    def raw_link(n,cover):
        return signed_link(carry.trust.origin,signed,SimpleNamespace(size=n,raw=cover),notes)
    return _read(kind,carry,requests,packet,raw_link,alternate_heads=alternate_heads,known_names=known_names,observed=observed)


def _read(kind,carry,requests,packet,raw_link,*,alternate_heads=(),known_names=(),observed=None):
    tags=(b"RBmask01",) if kind=="raw" else (b"RBcarry1",b"RBcarry2")
    require(kind in ("ordinary","grouped","raw") and type(packet) is list and len(packet)==4 and packet[0] in tags,
            "wrong original cumulative window certificate")
    tag,header,cover,proof=packet
    trust,n=carry.trust,carry.size
    if any(r[1]==n for r in requests):
        require(cover is None,"redundant original pin")
        cover=next(r[2] for r in requests if r[1]==n)
    qs,pins=original_queries(requests,n,cover)
    pool=Pool([route(k) for k in sorted({r[3] for r in requests}|set(known_names))],{}, {})
    reader=Reader(header)
    counts=defaultdict(int)
    frames=[]
    through=max((r[0] for r in requests),default=0) if tag==b"RBcarry2" else carry.epochs
    require(uint(through) and through<=carry.epochs,"unknown original release")
    if kind=="raw":
        require(all(q[0]==0 and q[7] is None for q in requests),"unverified auxiliary view in raw window")
        mask=reader.take((carry.epochs+7)//8)
        require(not carry.epochs%8 or mask[-1]<1<<(carry.epochs%8),"noncanonical source frame mask")
        selected={j+1 for j in range(carry.epochs) if mask[j//8]>>(j%8)&1}
    else:
        selected=set(range(1,through+1))
    suffix={}
    base=total=0
    for epoch in range(1,carry.epochs+1):
        length,terms=natural(reader),natural(reader)
        require(0<length<=1<<20 and base+length<=n and terms<1<<32,"wrong cumulative frame geometry")
        if epoch not in selected:
            names=reader.take(32) if terms else sha256(b"CPGRPS01"+bytes(4)).digest()
            suffix[epoch]=terms,names
            keys=[]
        else:
            total+=terms
            require(total<=len(proof),"oversized group list")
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
        peaks=[]
        chain=carry.trust.rules().initial_vm
        for epoch,(start,stop,keys) in enumerate(frames):
            pos=start
            roots=[]
            for width in aligned_widths(start,stop):
                roots.append(actual_hashes[pos,width])
                push_aligned(peaks,width,roots[-1])
                pos+=width
            if epoch+1 in selected:
                rows=[]
                for key in keys:
                    wire=key.to_bytes(32,"big")
                    ref=derived[wire][cursor[key]]
                    cursor[key]+=1
                    require(start<=ref.first<=ref.last<stop,"occurrence outside original application release")
                    rows.append((key,ref))
                m=manifest.Manifest(trust.policy,start,stop-start,tuple(roots),tuple(rows))
                manifests.append(m)
                statement=m.statement()
            else:
                count,names=suffix[epoch+1]
                forest=sha256(b"CPRAWS01"+pack(">I",len(roots))+b"".join(roots)).digest()
                statement=b"CPSRC001"+trust.policy+pack(">QQI",start,stop-start,count)+forest+names
            chain=sha256(b"CPCHAIN1"+chain+statement).digest()
        require(chain==carry.target and fold(tuple(h for _,h in peaks))==cover,
                "unbound cumulative original group or raw forest")
        signed_size,signed_root=raw_link(n,cover)
        if kind=="raw":
            if observed is not None:
                observed['issued_sizes']=(0,*(stop for _,stop,_ in frames))
                observed['external_signed_size']=signed_size
            return
        by_key,endpoints,last,grouped=source._histories(trust,manifests)
        if kind=="ordinary":
            context=(trust.rules(),endpoints[-1],signed_size,signed_root)
            views=[v.state for v in endpoints]
        else:
            context=source.groups.VerifiedGroupSource(trust.rules(),last,signed_size,signed_root)
            views=grouped
        checked_requests(kind,requests,context,dict(enumerate(views)))
        if observed is not None:
            require(kind=="ordinary" and len(manifests)==carry.epochs,"incomplete original history for continuation")
            observed['projection']=source.Projection(tuple(manifests),by_key,context,source.groups.VerifiedGroupSource(trust.rules(),last,signed_size,signed_root),
                                                     tuple(v.state for v in endpoints),tuple(grouped))
    answers,stats=inferred.read(n,{key:[None]*counts[key] for key in qs},qs,pins,proof,bind_roots=bind,
                                extra_cuts=tuple(a+w for a,w in required),observe_raw=observe,alternate_heads=alternate_heads)
    results=tuple(answers[route(k).to_bytes(32,"big"),size,lo,hi,last] for _,size,_,k,lo,hi,last,_ in requests)
    if kind=="raw":
        covered=joint.Windows([(a,b) for i,(a,b,_) in enumerate(frames,1) if i in selected])
        for q,ans in zip(requests,results,strict=True):
            _,_,_,_,lo,hi,last,_=q
            start=ans[-1][0] if last and ans else lo
            require(covered.count(start,hi)==hi-start,"omitted source frame may change the key history")
    return results,stats


def cold(kind,trust,host,notes,requests,packet,*,alternate_heads=()):
    v=caps.decode(packet)
    require(type(v) is list and len(v)==4 and v[0]==b"RCorig01" and type(v[1]) is bytes,
            "unknown bare-source cold envelope")
    with TemporaryDirectory() as d:
        path=Path(d)/"mapper.receipt"
        path.write_bytes(v[1])
        carry=source.authenticate(trust,path,host)
    return read(kind,carry,v[2],requests,v[3],notes,alternate_heads=alternate_heads)
