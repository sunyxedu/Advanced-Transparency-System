"""Strong original-issuer control: authenticate suffix group metadata and only the unresolved portions of queried groups."""

from bisect import bisect_left
from collections import defaultdict

from checkpoint_buffer import compact_ref
import checkpoint_manifest as manifest
from ct_cold_disclosure import TreeHash
import fork_checkpoint as carry
import mixed_earlier_cover as mixed
import mixed_native_issuer as native
from monotone_graph import Reader
import nested_postings as hist
from packed_digit_runs import require
import rank_envelope_batch as ranks
import shared_issuance_cover as issued
import shared_manifest_source as normalized
from shared_window_service import release
import snapshot_window_service as windows
from vindex_history import digest,uint


def intervals(qs,c):
    data=defaultdict(set)
    for k,a,b,_ in qs:
        if max(a,c)<b:data[k].add((max(a,c),b))
    out={}
    for k,spans in data.items():
        merged=[]
        for a,b in sorted(spans):
            if merged and a<=merged[-1][1]:merged[-1]=(merged[-1][0],max(merged[-1][1],b))
            else:merged.append((a,b))
        out[k]=merged
    return out


def known(ref):
    if ref.count==ref.last-ref.first+1:return range(ref.first,ref.last+1)
    if ref.count==2:return (ref.first,ref.last)
    return None


def discover(ref,spans,children):
    active=[(max(a,ref.first),min(b,ref.last+1)) for a,b in spans if a<=ref.last and ref.first<b]
    if not active:return []
    points=known(ref)
    if points is not None:return [p for a,b in active for p in points[bisect_left(points,a):bisect_left(points,b)]]
    interior=any(max(a,ref.first+1)<min(b,ref.last) for a,b in active)
    if not interior:return [p for p in (ref.first,ref.last) if any(a<=p<b for a,b in active)]
    left,right=children(ref);require(hist.join(left,right)==ref,'wrong actual source occurrence group branch')
    return discover(left,active,children)+discover(right,active,children)


def root_for(points,hashes):
    g=hist.Group()
    for p in points:g.append(hist.Node.single(p,hashes[p]))
    return g.root().ref.root


def build(m,kind,qs,first,mandatory=None):
    s=m.s;tip=m.frames.cuts[-1];old=m.frames.cuts[first];ids=sorted({first,tip.epoch}|{q[0] for q in qs})
    v={e:s.views[kind][e] for e in ids};q,pins=windows.parameters(kind,s.sources[kind],v,qs,tip.size,tip.raw)
    asked=sorted({k for k,*_ in q});public={k:i for i,k in enumerate(asked)};needs=intervals(q,old.size)
    later=defaultdict(list);frames=[];path=bytearray()
    for epoch in range(first,tip.epoch):
        a,b=m.frames.cuts[epoch:epoch+2];head,groups=normalized.stored_frame(s,epoch,a.size,b.size,rows=True);entries=[]
        for k,node in groups:
            ref=node.ref;cache={ref:node}
            def children(what):
                l,r=cache.pop(what).children;cache[l.ref]=l;cache[r.ref]=r;path.extend(compact_ref(l.ref)+compact_ref(r.ref));return l.ref,r.ref
            later[k].extend(discover(ref,needs.get(k,()),children));entries.append([public[k] if k in public else k.to_bytes(32,'big'),ref.first-a.size,ref.last-ref.first,ref.count,ref.root])
        frames.append([a.size,head.count,list(head.tiles),entries])
    prefix,uses,late=mixed.partition_positions(q,later,old.size)
    outputs={p for x in late for p in x};points=sorted(outputs|(set(range(mandatory,tip.size)) if mandatory is not None else set()));included=set(points)
    for base,n,tiles,items in frames:
        for x in items:
            a=base+x[1];r=hist.Ref(a,a+x[2],x[3],x[4]);values=known(r)
            if values is not None and all(p in included for p in values):x[4]=None
    links=bytearray();ranks._raw_packet(s.tree.at(tip.size),ranks._params(tip.size,pins),points,pins,links)
    return [b'MXgroups',first,s.catalogues[kind].prove(ids),frames,bytes(path),bytes(links),[s.raw[p] for p in points],native.prefix_open(s,kind,qs,first,prefix)]


def read(s,kind,qs,src,packet,mandatory=None):
    require(type(packet) is list and len(packet)==8 and packet[0]==b'MXgroups','incorrect original group suffix')
    _,first,witness,frames,path,links,raw,bands=packet;last=src[1].index
    require(uint(first) and first<last and type(frames) is list and len(frames)==last-first,'incorrect source epoch span')
    ids=sorted({first,last}|{q[0] for q in qs});views,clocks=issued.verify_with_clocks(src,ids,witness)
    c,_,_=release(kind,views[first]);end,head,_=release(kind,views[last]);q,pins=windows.parameters(kind,src,views,qs,end,head)
    require(mandatory is None or uint(mandatory) and mandatory<=end,'invalid requested raw range')
    wanted=sorted({k for k,*_ in q});need=intervals(q,c);later=defaultdict(list);stack=Reader(path);at=c;statements=[]
    for start,n,roots,rows in frames:
        require(start==at and uint(n) and 0<n<=1<<20 and type(rows) is list,'unlinked original frame');parsed=[];seen=set()
        for t,i,span,num,h in rows:
            if type(t) is int:require(0<=t<len(wanted),'different requested key');k=wanted[t]
            else:require(digest(t),'invalid original route');k=int.from_bytes(t,'big')
            require(k not in seen and uint(i) and uint(span) and i+span<n and uint(num) and (h is None or digest(h)),'invalid original group fields');seen.add(k)
            ref=hist.Ref(at+i,at+i+span,num,bytes(32) if h is None else h);ref.encode();require(h is not None or known(ref) is not None,'unresolved opaque root')
            later[k].extend(discover(ref,need.get(k,()),lambda _:(normalized._ref(stack),normalized._ref(stack))));parsed.append((k,ref,h is None))
        statements.append((at,n,roots,parsed));at+=n
    stack.done();require(at==end,'source span does not reach genuine final head')
    early,uses,late=mixed.partition_positions(q,later,c);outputs={p for v in late for p in v};points=sorted(outputs|(set(range(mandatory,end)) if mandatory is not None else set()))
    require(type(raw) is list and len(raw)==len(points) and all(type(b) is bytes for b in raw),'missing actual original payload')
    bodies=dict(zip(points,raw,strict=True));hashes={p:TreeHash.leaf(b) for p,b in bodies.items()}
    r=Reader(links);ranks._read_raw(end,ranks._params(end,pins),points,pins,hashes,r);r.done();chain=clocks[first]
    for start,n,roots,rows in statements:
        final=[]
        for k,ref,omitted in rows:
            if omitted:
                known_positions=known(ref);require(all(p in hashes for p in known_positions),'source root lacks authentic payloads');ref=hist.Ref(ref.first,ref.last,ref.count,root_for(known_positions,hashes))
            final.append((k,ref))
        m=manifest.Manifest(s.trust.policy,start,n,tuple(roots),tuple(final));chain=carry.append(chain,m.statement())
    require(chain==clocks[last],'source group references do not match the genuine original CARRY')
    before=native.prefix_read(kind,qs,src,views,first,early,bands)
    result=tuple((before[i] if i is not None else ())+tuple((p,bodies[p]) for p in part) for i,part in zip(uses,late,strict=True))
    return result,tuple(bodies[p] for p in range(mandatory,end)) if mandatory is not None else ()
