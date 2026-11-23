"""Read old native key windows using joint incidence lists bound by the original per-issuance CARRY digests."""

from bisect import bisect_left
from collections import defaultdict
from math import comb
from types import SimpleNamespace

import checkpoint_manifest as manifest
from compact_manifest_projection import Pool, get_keys, natural, put_keys
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from certified_posting_incidence import CountingLimit,Incidence,allocation,hints,ranges,subset_at,subset_rank
import fork_checkpoint as carry
from monotone_graph import Reader
import nested_postings as hist
from packed_digit_runs import require
import rank_envelope_batch as ranks
from rfc_source_batch import aligned_widths
import shared_issuance_cover as issued
from shared_manifest_source import stored_frame
from shared_window_service import merged,release
import snapshot_window_service as windows
from vindex_history import digest,uint


class Ends:
    """An alternative product layout conditioned on the native first/last of each group."""
    def __init__(self,n,fields):
        self.n=n
        self.fields=tuple(fields)
        self.total=1
        self.radices=[]
        for a,b,k in self.fields:
            require(0<=a<=b<n and 1<=k<=b-a+1 and (a==b)==(k==1),'impossible native posting bounds')
            radix=1 if k==1 else comb(b-a-1,k-2)
            self.radices.append(radix);self.total*=radix

    def rank(self,rows):
        value=0
        for points,(a,b,k),radix in zip(rows,self.fields,self.radices,strict=True):
            require(len(points)==k and (a,b)==(points[0],points[-1]),'incorrect original extrema')
            interior=0 if k<=2 else subset_rank(b-a-1,[x-a-1 for x in points[1:-1]])
            value=value*radix+interior
        return value

    def at(self,rank):
        require(0<=rank<self.total,'invalid fenced candidate')
        rows=[]
        for (a,b,k),radix in reversed(tuple(zip(self.fields,self.radices))):
            rank,j=divmod(rank,radix)
            rows.append((a,) if k==1 else (a,*(a+1+x for x in subset_at(b-a-1,k-2,j)),b))
        return tuple(reversed(rows))


def _present(node):
    out=[];stack=[node]
    while stack:
        current=stack.pop()
        if current.children is None:out.append(current.ref.first)
        else:stack.extend(reversed(current.children))
    return out


def _overlap(spans,lo,hi):
    return any(a<hi and lo<b for a,b in spans)


def _jobs(qs):
    by=defaultdict(list)
    for k,a,b,_ in qs:
        if a<b:
            by[k].append((a,b))
    return {k:merged(v) for k,v in by.items()}


def _values(s,keys):
    wanted=set()
    for q in keys:
        _,_,_,key,lo,hi,last,_=q
        hits=s.get(key,())
        x,y=bisect_left(hits,lo),bisect_left(hits,hi)
        wanted.update(hits[max(x,y-1) if last else x:y])
    return wanted


def _position_wire(start,points,returning):
    wire=bytearray(varint(len(points)))
    previous=start-1
    mask=bytearray((len(points)+7)//8)
    for i,p in enumerate(points):
        wire.extend(varint(p-previous-1));previous=p
        if p in returning:
            mask[i//8]|=1<<(i%8)
    return bytes(wire+mask)


def _group_wire(actual,eligible,local,ends,max_states):
    out=bytearray([int(ends)])
    fields=[];selection=[]
    for key,node in actual:
        ref=node.ref
        if key not in eligible:
            out.extend(varint(2*ref.count)+varint(ref.first)+varint(ref.last-ref.first)+ref.root)
            continue
        positions=tuple(local[p] for p in _present(node))
        out.extend(varint(2*ref.count+1))
        selection.append(positions)
        if ends:
            a,b=positions[0],positions[-1]
            out.extend(varint(a))
            if len(positions)>1:out.extend(varint(b-a-1))
            fields.append((a,b,len(positions)))
    space=Ends(len(local),fields) if ends else Incidence(len(local),[len(v) for v in selection],max_states=max_states)
    return bytes(out),space,space.rank(selection)


def build(s,kind,requests,*,extra=0,style='best',max_states=1<<20):
    require(style in ('best','union','extrema') and uint(extra),'invalid historical witness request')
    size=[release(kind,v)[0] for v in s.views[kind]]
    end=len(size)-1
    all_spans=merged((q[4],q[5]) for q in requests)
    frames=[j for j in range(1,end+1) if _overlap(all_spans,size[j-1],size[j])]
    ids=sorted({end,*[q[0] for q in requests],*frames,*[j-1 for j in frames]})
    v={i:s.views[kind][i] for i in ids}
    source=s.sources[kind]
    normal,pins=windows.parameters(kind,source,v,requests,size[-1],release(kind,v[end])[1])
    needed=_jobs(normal)
    names=sorted({q[3] for q in requests})
    live=Pool([route(k) for k in names],{}, {})
    # The honest source already has per-key archive postings. Intersect the sorted
    # leaf sets to identify genuine output bodies independently of all hints.
    true=defaultdict(list)
    stored=[]
    for e in frames:
        head,rows=stored_frame(s,e-1,size[e-1],size[e],rows=True)
        for key,node in rows:
            if _overlap(needed.get(key,()),node.ref.first,node.ref.last+1):
                true[key].extend(_present(node))
        stored.append((head,rows))
    received=_values({k:true[route(k)] for k in names},requests)
    packets=[];radices=[];ordinals=[];fixed=0;unowned=0
    for e,(head,rows) in zip(frames,stored):
        required={key for key,node in rows if _overlap(needed.get(key,()),node.ref.first,node.ref.last+1)}
        selected=sorted({p for key,node in rows if key in required for p in _present(node)})
        local={p:i for i,p in enumerate(selected)}
        eligible=required|{key for key,node in rows if node.ref.first in local and node.ref.last in local
                            and node.ref.count<=local[node.ref.last]-local[node.ref.first]+1
                            and all(p in local for p in _present(node))}
        keywire=varint(len(rows))+put_keys(live,[k for k,_ in rows])
        options=[]
        for using in ([False,True] if style=='best' else [style=='extrema']):
            try:
                body,space,ordinal=_group_wire(rows,eligible,local,using,max_states)
            except CountingLimit:
                if style=='best':continue
                raise
            options.append((8*len(body)+(space.total-1).bit_length(),body,space,ordinal))
        _,groupwire,space,ordinal=min(options,key=lambda item:item[0])
        values=[s.raw[p] if p in received else TreeHash.leaf(s.raw[p]) for p in selected]
        pool=Pool([],{}, {p:TreeHash.leaf(s.raw[p]) for p in selected})
        tiles=bytearray()
        at=size[e-1]
        for w,h in zip(aligned_widths(at,size[e]),head.tiles,strict=True):
            if (at,w) not in pool.nodes:tiles.extend(h)
            at+=w
        packets.append([e,keywire,groupwire,_position_wire(size[e-1],selected,received),values,bytes(tiles)])
        radices.append(space.total);ordinals.append(ordinal)
        fixed+=space.total==1
        unowned+=sum(p not in received for p in selected)
    caps,hypotheses=allocation(radices,extra)
    hint=hints(ordinals,radices,caps)
    raw=bytearray();ranks._raw_packet(s.tree.at(size[-1]),ranks._params(size[-1],pins),(),pins,raw)
    return [b'NPset001',extra,s.catalogues[kind].prove(ids),bytes(raw),packets,hint],dict(
        frames=len(frames),fully_inferred=fixed,hash_only_slots=unowned,outputs=len(received),
        hint_bytes=len(hint),hint_bits=(hypotheses-1).bit_length(),rectangular_caps=caps,
        candidate_bits=[(n-1).bit_length() for n in radices])


def _load_frame(e,kpacket,gpacket,ipacket,values,tiles,live,base,limit,needed,max_states):
    r=Reader(ipacket);n=natural(r)
    require(type(values) is list and len(values)==n<=limit-base,'invalid candidate pool size')
    points=[];p=base-1
    for _ in range(n):
        p+=natural(r)+1;require(p<limit,'candidate position past issuance');points.append(p)
    mask=r.take((n+7)//8);r.done()
    require(not n%8 or mask[-1]<1<<(n%8),'noncanonical output mask')
    bodies={};shadows={}
    for i,(p,x) in enumerate(zip(points,values)):
        if mask[i//8]>>(i%8)&1:
            require(type(x) is bytes,'invalid original output body');bodies[p]=x
        else:
            require(digest(x),'invalid candidate original leaf');shadows[p]=x
    pool=Pool([],bodies,shadows)
    kr=Reader(kpacket);groups=natural(kr)
    require(groups<=len(gpacket),'oversized native group vector')
    keys=get_keys(live,groups,kr);kr.done()
    r=Reader(gpacket);mode=r.number(1);require(mode in (0,1),'invalid incidence template')
    descriptors=[];counts=[];fields=[]
    for key in keys:
        flags=natural(r);k=flags//2
        require(1<=k<=limit-base,'invalid group cardinality')
        if flags&1:
            require(k<=n,'too few candidate positions')
            counts.append(k);descriptors.append(None)
            if mode:
                a=natural(r);b=a if k==1 else a+1+natural(r)
                fields.append((a,b,k))
        else:
            a=natural(r);b=a+natural(r);ref=hist.Ref(a,b,k,r.take(32));ref.encode()
            require(base<=a<=b<limit and not _overlap(needed.get(key,()),a,b+1),'opaque group intersects protected query')
            descriptors.append(ref)
    r.done()
    native=Ends(n,fields) if mode else Incidence(n,counts,max_states=max_states)
    tile_roots=[]
    if tiles is not None:
        rr=Reader(tiles);at=base
        for w in aligned_widths(base,limit):
            h=pool.nodes.get((at,w))
            tile_roots.append(rr.take(32) if h is None else h);at+=w
        rr.done()
    return SimpleNamespace(epoch=e,base=base,end=limit,keys=keys,descs=descriptors,native=native,
                           points=points,roots=tuple(tile_roots),pool=pool,bodies=bodies)


def read(source,kind,requests,packet,*,maximum_extra=0,max_states=1<<20):
    require(type(packet) is list and len(packet)==6 and packet[0]==b'NPset001','invalid original incidence wire')
    _,extra,issued_proof,raw_links,parts,hint=packet
    end=source[1].index
    require(uint(extra) and extra<=maximum_extra and type(parts) is list,'unapproved candidate trial budget')
    epochs=[p[0] for p in parts if type(p) is list and len(p)==6]
    require(len(epochs)==len(parts) and all(type(p[5]) is bytes for p in parts) and all(uint(e) and 1<=e<=end for e in epochs)
            and epochs==sorted(set(epochs)),'incorrect issuer frame list')
    ids=sorted({end,*[q[0] for q in requests],*epochs,*[e-1 for e in epochs]})
    views,clocks=issued.verify_with_clocks(source,ids,issued_proof)
    n,root,_=release(kind,views[end])
    normal,pins=windows.parameters(kind,source,views,requests,n,root)
    covered=merged((release(kind,views[e-1])[0],release(kind,views[e])[0]) for e in epochs)
    for _,a,b,_ in normal:
        require(a==b or any(l<=a and b<=r for l,r in covered),'a requested interval lacks a native source frame')
    r=Reader(raw_links);ranks._read_raw(n,ranks._params(n,pins),(),pins,{},r);r.done()
    live=Pool([route(k) for k in sorted({q[3] for q in requests})],{}, {})
    needed=_jobs(normal)
    frames=[_load_frame(*p,live,release(kind,views[p[0]-1])[0],release(kind,views[p[0]])[0],needed,max_states)
            for p in parts]
    spaces=[f.native.total for f in frames];caps,_=allocation(spaces,extra)
    groups=defaultdict(list);raw={};trials=calculated=0
    for f,candidates in zip(frames,ranges(hint,spaces,caps)):
        raw.update(f.bodies)
        refs={}
        for ordinal in candidates:
            trials+=1
            local=f.native.at(ordinal)
            if len({p for row in local for p in row})!=len(f.points):
                continue
            it=iter(local);entries=[];actual={}
            for key,desc in zip(f.keys,f.descs):
                if desc is None:
                    row=tuple(f.points[p] for p in next(it))
                    if row not in refs:
                        refs[row]=f.pool.ref(row)
                        calculated+=1
                    desc=refs[row]
                    actual[key]=row
                entries.append((key,desc))
            m=manifest.Manifest(source[0].policy,f.base,f.end-f.base,f.roots,tuple(entries))
            if carry.append(clocks[f.epoch-1],m.statement())==clocks[f.epoch]:
                for key,row in actual.items():
                    if key in needed:groups[key].extend(row)
                break
        else:raise ValueError('no candidate matches the original native mapper commitment')
    out=[];used=set()
    for key,lo,hi,last in normal:
        ps=groups.get(key,());a,b=bisect_left(ps,lo),bisect_left(ps,hi)
        selected=ps[max(a,b-1) if last else a:b]
        require(all(p in raw for p in selected),'missing a required original body')
        used.update(selected)
        out.append(tuple((p,raw[p]) for p in selected))
    require(used==raw.keys(),'unrequested body disclosure')
    return tuple(out),dict(actual_trials=trials,native_group_reconstructions=calculated,
                           candidate_frames=len(frames),output_bodies=len(raw))
