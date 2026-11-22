"""Serve complete historical key windows from approved projected source cuts and the original registered issuers."""

from bisect import bisect_left
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from check_derived_source_cut import pack,unpack
from check_source_cut_batch import _signed,rows_from_bytes
from check_source_cut_suffix import native
from check_source_cut_transport import restore,transform,TAG
import checkpoint_manifest as manifest
from ct_semantic_index import key_bytes,verified_journal
import nested_postings as posting
from packed_digit_runs import require
import rank_source_windows as windows
from rfc_source_batch import aligned_widths
import shared_issuance_cover as issued
import shared_manifest_source as source
from shared_window_service import checked_requests
import source_cut_batch as batch
from vindex_history import digest,uint


def unregistered(qs):return tuple([0,n,raw,k,lo,hi,last,None] for _,n,raw,k,lo,hi,last,_ in qs)


def transported(fields):
    cert=fields[1]
    candidates=[pack(fields)]
    if cert[:4]==b'\1\0\0\0':
        for i in range(3):candidates.append(pack([fields[0],TAG+bytes([i])+transform(cert,i),*fields[2:]]))
    return min(candidates,key=len)


def _shrink(node,stop):
    if node.ref.last<stop:return node
    if node.ref.first>=stop:return None
    left,right=(_shrink(v,stop) for v in node.children)
    return posting.Node.branch(left,right) if left and right else left or right


def projected(s,stop):
    issued=s.views['ordinary'];calendar=[v.size for v in issued];e=bisect_left(calendar,stop)
    require(0<e<len(calendar),'wrong normalized source cover')
    view=issued[:e]+[SimpleNamespace(size=stop,raw=s.tree.at(stop).root)]
    archive=SimpleNamespace(trust=s.trust,tree=s.tree,raw=s.raw,views={'ordinary':view})
    def frame(_archive,i,a,b,*,rows):
        if b==calendar[i+1]:return source.stored_frame(s,i,a,b,rows=rows)
        require(i==e-1 and b==stop,'wrong incomplete final source frame')
        _,handles=source.stored_frame(s,i,a,calendar[i+1],rows=True)
        subset=[(k,v) for k,node in handles if (v:=_shrink(node,b)) is not None]
        tree=s.tree.at(b);tiles=[];p=a
        for w in aligned_widths(a,b):tiles.append(tree.subroot(p,w));p+=w
        m=manifest.Manifest(s.trust.policy,a,b-a,tuple(tiles),tuple((k,v.ref) for k,v in subset))
        return manifest.Header.original(s.trust.policy,m.statement(),m.roots),subset if rows else ()
    return archive,frame


def frame_ids(s,qs,stop):
    calendar=[v.size for v in s.views['ordinary'] if v.size<stop]+[stop];used=set()
    for _,_,_,key,lo,hi,last,_ in qs:
        if lo==hi:continue
        if last:
            lo=next((i for i in range(hi-1,lo-1,-1) if key in s.labels[i]),lo)
        used.update(i for i,(a,b) in enumerate(zip(calendar,calendar[1:]),1) if a<hi and lo<b)
    return used


def assign(questions,sizes):
    result={}
    for i,q in enumerate(questions):
        j=bisect_left(sizes,q[1]);require(j<len(sizes),'query outside all authenticated source covers')
        result.setdefault(sizes[j],[]).append(i)
    return result


def build(s,kind,questions,all_rows,covers):
    end=len(s.raw);chosen=sorted(set(covers)-{end});locations={v.size:i for i,v in enumerate(all_rows)}
    require(all(t in locations for t in chosen),'unproved retrospective cover')
    ids=[locations[t] for t in chosen];selected=[all_rows[i] for i in ids]
    offered=sorted({*chosen,end});allocation=assign(questions,offered)
    require(all(t in allocation for t in chosen),'unused retrospective row')
    proofs=[]
    for stop,positions in allocation.items():
        qs=unregistered([questions[i] for i in positions])
        archive,load_frame=projected(s,stop)
        packet,_=windows.build(archive,qs,frame_ids=frame_ids(s,qs,stop),frame_source=load_frame)
        proofs.append([stop,packet])
    views=s.catalogues[kind].prove(sorted({q[0] for q in questions})) if kind!='raw' else b''
    return [ids,b''.join(v.encode() for v in selected),batch.expose(all_rows,ids) if ids else b'',views,proofs]


def authorities(trust,images,host,notes,kind,cert,signature,prior):
    require(kind in ('raw','ordinary','grouped') and type(cert) is bytes,'wrong native receipt role')
    with TemporaryDirectory() as folder:
        path=Path(folder)/'source';path.write_bytes(restore(cert))
        j=verified_journal(host,images['cut' if kind=='raw' else 'bridge'],path)
    if kind=='raw':
        require(prior==b'','unexpected original auxiliary role');child=j
    else:
        require(len(j)==360 and j[:40]==b'BNclaim1'+bytes.fromhex(images['cut']),'different source-to-directory bridge')
        child=j[40:232]
        for role,offset in (('ordinary',232),('grouped',296)):
            require(j[offset:offset+32]==bytes.fromhex(images[role]),'different original registered issuer')
            if role==kind:require(j[offset+32:offset+64]==sha256(prior).digest(),'different original issued history')
    require(len(child)==192 and child[:80]==b'BUcert01'+trust.raw_image+b'CPCARRY1'+trust.policy,'unapproved original stateful source')
    end=int.from_bytes(child[80:88],'big');epoch=int.from_bytes(child[88:92],'big')
    require(0<epoch<=end and epoch<1<<trust.bits,'incorrect original publication count')
    parent=batch.Cut(end,epoch,child[92:124],child[124:156])
    original=None
    if kind=='raw':
        signed=_signed(trust,end,parent.raw,signature,notes)
    else:
        original=native(kind,trust,images[kind],prior,signature,notes)
        tip=original[1]
        actual=(tip.state.size,tip.state.raw,tip.vm) if kind=='ordinary' else (tip.cut.size,tip.cut.raw,tip.cut.continuation)
        require((tip.index,*actual)==(epoch,end,parent.raw,parent.chain),'unmatched terminal raw and semantic state')
        signed=original[2],original[3]
    return child,parent,signed,original


def receive(trust,images,host,notes,kind,queries,packet):
    fields=unpack(packet)
    require(type(fields) is list and len(fields)==5 and fields[0]==b'BNquery1','wrong projected query envelope')
    _,cert,signature,prior,content=fields
    child,parent,signed,original=authorities(trust,images,host,notes,kind,cert,signature,prior)
    end=parent.size
    require(type(content) is list and len(content)==5,'incomplete historical evidence')
    ids,encoded,path,openings,parts=content
    rows=rows_from_bytes(encoded)
    if rows:batch.read(trust.raw_image,trust.policy,[v.size for v in rows],child,ids,rows,path)
    else:require(ids==[] and path==b'','superfluous retrospective openings')
    trusted={v.size:v for v in rows}
    require(len(trusted)==len(rows) and end not in trusted,'duplicate or redundant source cutoff')
    trusted[end]=parent
    for q in queries:
        require(type(q) in (tuple,list) and len(q)==8,'unrecognized application query')
        i,n,raw,k,lo,hi,last,aux=q
        require(uint(i) and uint(n) and n<=end and digest(raw) and key_bytes(k) and uint(lo) and uint(hi) and lo<=hi<=n
                and type(last) is bool,'invalid original cutoff, key or window')
        if n in trusted:require(raw==trusted[n].raw,'different sealed historical raw root')
        if kind=='raw':require(i==0 and aux is None,'unverified auxiliary requirement on raw role')
    if kind=='raw':require(openings==b'','unexpected native issuer proof')
    else:
        views=issued.verify(original,sorted({q[0] for q in queries}),openings)
        checked_requests(kind,queries,original,views)
    assignment=assign(queries,sorted(trusted))
    require([v[0] for v in parts]==list(assignment),'query allocation differs from authenticated covers')
    answers=[None]*len(queries)
    for stop,proof in parts:
        authority=trusted[stop];indexes=assignment[stop]
        qs=unregistered([queries[i] for i in indexes])
        def bind(n,value):
            require((n,value)==(stop,authority.raw),'projected normalized source and raw head differ')
            return signed
        result,_=windows._read('raw',source.Carry(trust,stop,authority.epoch,authority.chain),qs,proof,bind)
        for i,v in zip(indexes,result,strict=True):answers[i]=v
    return tuple(answers)
