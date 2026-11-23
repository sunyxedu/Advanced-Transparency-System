"""Bind an RFC checkpoint, ordered byte projections and optional raw or conditional posting digests."""

from bisect import bisect_left
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import pack,unpack
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from byte_row_projection import decode_plan,pieces
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint,verified_journal
from emitter_hash_cut import optimize
from native_reorder_tape import natural,take
import nested_binary_control as typed
import nested_postings as hist
import nested_terminal as mmr
from packed_digit_runs import require
from partial_raw_gap_service import cover_hash,proof
from partial_wasm_guard import sparse_evaluate
import rank_envelope_batch as original
from rank_page_cover import Directory
from row_projection_transport import selector,members
import shared_window_genesis as genesis
import shared_window_genesis_head as signed
from vindex_history import digest


def H(b):return sha256(b).digest()


def projection(raw,shape):
    selected=[];n=len(raw)
    for a,b,m in pieces(n,decode_plan(n,shape)):
        if m is None:selected.append(raw[a:b])
        elif m:require(all(not (m>>v&1) for v in raw[a:b]),'false native excluded value')
    return b''.join(selected)


def observations(rows):
    tree=Directory(TreeHash,True);buf=bytearray();count=0
    def flush():
        if count:tree.append_leaf(TreeHash.leaf(b'SFobpg01'+pack('>I',count)+buf))
    for n,shape,seen in rows:
        entry=pack('>II',n,len(shape))+shape+seen
        if count==256 or 13+len(buf)+len(entry)>64<<20:
            flush();buf.clear();count=0
        buf.extend(entry);count+=1
    flush()
    return tree.root()


def groups(labels,base):
    by={}
    for i,ks in enumerate(labels,base):
        for k in set(ks):by.setdefault(k,[]).append(i)
    ordered=[(route(k),by[k]) for k in sorted(by)]
    require(len({k for k,_ in ordered})==len(ordered),'ambiguous routed names')
    return ordered


def group_ref(points,leaf):
    peaks=[]
    for j,p in enumerate(points):hist.carry(j,peaks,hist.atom(p,leaf[p]),hist.join)
    return hist.fold(peaks,hist.join)


def group_desc(base,by,rs):
    body=bytearray(b'SFgrps01'+pack('>I',len(rs)))
    for k in sorted(rs):
        body.extend(k.to_bytes(32,'big')+pack('>I',len(by[k])))
        for p in by[k]:body.extend(pack('>I',p-base))
        body.extend(rs[k])
    return H(body)


def leaf_desc(base,hs):
    return H(b'SFleav01'+pack('>I',len(hs))+b''.join(pack('>I',p-base)+hs[p] for p in sorted(hs)))


def cut_leaf(e,start,end,raw,obs,leaves,gs):
    return TreeHash.leaf(b'SFframe1'+pack('>IQQ',e,start,end)+raw+obs+leaves+gs)


class Source:
    def __init__(self,rows,shapes,labels,dates,mode='mixed',*,proposed=None):
        require(len(rows)==len(shapes)==len(labels) and dates and dates[-1]==len(rows)
                and dates==sorted(set(dates)) and dates[0]>0,'invalid source frame calendar')
        self.raw=rows;self.labels=labels;self.dates=dates;self.shapes=shapes
        self.tree=Directory(TreeHash,True);self.catalogue=Directory(TreeHash,True)
        self.seen=[];self.cuts=[];self.mode=mode
        job=BytesIO();job.write(b'SFinput1'+pack('>I',len(dates)));start=0
        for e,end in enumerate(dates,1):
            job.write(pack('>I',end-start))
            ordered=groups((proposed if proposed is not None else labels)[start:end],start);by=dict(ordered)
            emitters={p for ps in by.values() for p in ps}
            partial={p for p in range(start,end) if shapes[p]}
            if mode=='all':keep=partial;native=set()
            elif mode=='emit':keep=emitters&partial;native=set()
            elif mode=='none':keep=set();native=set()
            elif mode=='groups':keep=set();native=set(by)
            elif mode=='mixed':
                cut=optimize(by,known=emitters-partial);keep=set(cut.positions);native=set(cut.groups)
            else:raise ValueError('unknown source field profile')
            leaf={};obs=[]
            for p in range(start,end):
                row=rows[p];shape=shapes[p];visible=projection(row,shape);self.seen.append(visible)
                h=TreeHash.leaf(row);leaf[p]=h
                self.tree.append_leaf(h);obs.append((len(row),shape,visible))
                job.write(pack('>IIB',len(row),len(shape),int(p in keep))+shape+row)
            job.write(pack('>I',len(native)));refs={}
            for k in sorted(native):
                ps=by[k];job.write(k.to_bytes(32,'big')+pack('>I',len(ps)))
                for p in ps:job.write(pack('>I',p-start))
                refs[k]=group_ref(ps,leaf).root
            gd=group_desc(start,by,refs)
            h=cut_leaf(e,start,end,self.tree.root(),observations(obs),leaf_desc(start,{p:leaf[p] for p in keep}),gd)
            self.catalogue.append_leaf(h)
            self.cuts.append(SimpleNamespace(start=start,end=end,root=self.tree.root(),keep=keep,groups=native,
                                              refs=refs,group_digest=gd,proposed=by))
            start=end
        self.job=job.getvalue()
        self.journal=b'SFclaim1'+pack('>IQ',len(dates),len(rows))+self.tree.root()+self.catalogue.root()


def _jobs(q,labels):
    posts={}
    for p,names in enumerate(labels):
        for k in set(names):posts.setdefault(k,[]).append(p)
    answers=[]
    for _,_,_,k,a,b,last,_ in q:
        ps=posts.get(k,());l,r=bisect_left(ps,a),bisect_left(ps,b)
        answers.append(ps[max(l,r-1) if last else l:r])
    return answers,{p for row in answers for p in row}


def _raw_covers(pins,certified,need):
    extra={i:h for i,h in pins.items() if i not in certified}
    if not (extra or need):return []
    last=max(max(extra,default=0),max(need,default=-1)+1)
    first=min(i for i in certified if i>=last)
    result=[]
    for end in sorted({first,max(certified)}):
        active={end:certified[end],**extra}
        result.append((end,active))
        all_roots={**active,**{i:h for i,h in certified.items() if i<=end}}
        if active!=all_roots:result.append((end,all_roots))
    return result


def delivery(src,dates,q,signal,receipt,*,ignore_groups=False):
    pins,_,n=genesis.public_request(dates,q)
    require(dates==src.dates[:len(dates)] and dates[-1]==n,'not a covered original calendar')
    _,out=_jobs(q,src.labels[:n])
    shape=bytearray();values=bytearray();gaps={i for i in range(n) if src.shapes[i]}
    complete=set(range(n))-gaps|out
    for p in range(n):
        d=src.shapes[p];shape.extend(varint(len(src.raw[p]))+varint(len(d))+d)
        values.extend(src.raw[p] if p in complete else src.seen[p])
    states=[];need=set();raw_fields=bytearray()
    returned_partial=sorted(out&gaps)
    for c in src.cuts[:len(dates)]:
        base,end=c.start,c.end
        ordered=groups(src.labels[base:end],base);by=dict(ordered);keys=sorted(by)
        enabled=not ignore_groups
        chosen=c.groups if enabled else set()
        require(not enabled or chosen<=by.keys(),'proposed group absent from actual guarded labels')
        hs={p:TreeHash.leaf(src.raw[p]) for p in c.keep}
        missing={p for k,ps in ordered if k not in chosen for p in ps if p not in complete and p not in hs}
        infer={k for k in chosen if all(p in complete or p in c.keep or p in missing for p in by[k])}
        trusted=c.keep|{p for k in infer for p in by[k]}
        local=returned_partial[bisect_left(returned_partial,base):bisect_left(returned_partial,end)]
        need.update(missing);need.update(p for p in local if p not in trusted)
        raw_fields.extend(b''.join(TreeHash.leaf(src.raw[p]) for p in sorted(missing)))
        states.append([None if end in pins or end==len(src.raw) else c.root,
                       selector((p-base for p in c.keep),end-base),b''.join(hs[p] for p in sorted(c.keep-complete)),
                       selector((j for j,k in enumerate(keys) if k in chosen),len(keys)) if enabled else None,
                       b''.join(c.refs[k] for k in sorted(chosen-infer)) if enabled else c.group_digest])
    certified={0:TreeHash.empty,len(src.raw):src.tree.root(),**{c.end:c.root for c in src.cuts[:len(dates)]}}
    candidates=[]
    for i,(end,active) in enumerate(_raw_covers(pins,certified,need)):
        edge_bytes=bytearray([i])
        original._raw_packet(src.tree.at(end),original._params(end,active),sorted(need),active,edge_bytes)
        candidates.append(bytes(edge_bytes))
    edges=min(candidates,key=len,default=b'')
    return [b'SFread01',signal,dates,receipt,[len(src.dates),proof(src.catalogue,list(range(len(dates))))],
            bytes(shape),selector(out&gaps,n),bytes(values),states,bytes(raw_fields),bytes(edges)]


def _project(guard,extra,pieces_for_mapper):
    if extra is None:
        return sparse_evaluate(guard,[(n,parts) for n,parts in pieces_for_mapper])
    operation,needles=extra
    return operation(guard,pieces_for_mapper,needles)


def read(trust,role,dates,q,packet,approved,host,guard,go,*,predicate=None,installed=None):
    require(type(packet) is list and len(packet)==11 and packet[0]==b'SFread01','wrong emitter source format')
    _,sig,calendar,receipt,certificate,meta,mask,body,selected,rawmissing,edges=packet
    require(calendar==dates and dates and len(dates)==len(selected) and role in ('ordinary','grouped'),'wrong requested calendar')
    if installed is None:
        require(type(receipt) is bytes and receipt,'missing conditional source proof')
        with TemporaryDirectory() as tmp:
            file=Path(tmp)/'source.receipt';file.write_bytes(receipt)
            journal=verified_journal(host,approved,file)
    else:require(receipt==b'','unexpected source proof');journal=installed
    require(len(journal)==84 and journal[:8]==b'SFclaim1','incorrect conditional native source')
    total_epochs,terminal=unpack('>IQ',journal[8:20]);signed_root=journal[20:52]
    require(dates[-1]<=terminal and len(dates)<=total_epochs and certificate[0]==total_epochs,'source coverage too short')
    signed_size,_=signed.read_digest(trust.origin,terminal,signed_root,sig,go)
    pins,aux,n=genesis.public_request(dates,q);require(dates[-1]==n,'incomplete mapper calendar')
    included=members(mask,n);stream=BytesIO(meta);data=BytesIO(body);frames=[];ready={};output={}
    parse_shape=[];total=used_bytes=0
    for p in range(n):
        size=natural(stream);d=take(stream,natural(stream))
        require(size<=(4<<20)-12,'row too large')
        spec=decode_plan(size,d);hidden=sum(b-a for a,b,_ in spec);total+=size
        if p in included or not d:
            row=take(data,size);visible=projection(row,d);ready[p]=TreeHash.leaf(row);output[p]=row
        else:visible=take(data,size-hidden)
        used_bytes+=len(visible);parse_shape.append((size,d,visible))
        cur=BytesIO(visible);cuts=[]
        for a,b,ex in pieces(size,spec):
            if predicate is None:
                if ex is None:cuts.append((a,take(cur,b-a)))
            else:
                needles=predicate[1]
                tag=128 if ex is None else sum(1<<i for i,k in enumerate(needles) if ex>>k&1)
                cuts.append((tag,take(cur,b-a) if ex is None else b-a))
        require(not cur.read(1),'surplus projected row')
        frames.append((size,cuts))
    require(total<1<<29 and not stream.read(1) and not data.read(1),'surplus projection')
    labels=_project(guard,predicate,frames)
    require(len(labels)==n,'incomplete original guarded execution')
    answers,users=_jobs(q,labels)
    require(included=={p for p in users if parse_shape[p][1]},'invalid or missing returned record')
    native=genesis.BinaryIndex() if role=='ordinary' else genesis.GroupIndex(trust.rules())
    require(0 not in aux or aux[0]==native.root,'different genesis')
    certified={0:TreeHash.empty,terminal:signed_root}
    require(0 not in pins or pins[0]==TreeHash.empty,'different empty raw pin')
    require(terminal not in pins or pins[terminal]==signed_root,'different terminal raw pin')
    need=set();root_fields=[];rawfields=BytesIO(rawmissing);base=0;returned_partial=sorted(included)
    metrics=dict(selected_leaves=0,selected_groups=0,transmitted_leaves=0,transmitted_groups=0,missing_leaves=0,
                 native_group_rebuilds=0)
    for e,(end,state) in enumerate(zip(dates,selected,strict=True),1):
        require(type(state) is list and len(state)==5,'invalid source field page')
        disclosed,indices,hwire,grp,gwire=state
        if end in pins or end==terminal:
            require(disclosed is None,'unnecessary native raw root');rh=pins[end] if end in pins else signed_root
        else:
            require(digest(disclosed),'invalid original raw root');rh=disclosed
        certified[end]=rh
        hs=BytesIO(hwire);keep={base+p for p in members(indices,end-base)}
        for p in sorted(keep):
            if p not in ready:ready[p]=take(hs,32);metrics['transmitted_leaves']+=1
        require(not hs.read(1),'surplus optional native leaves')
        ordered=groups(labels[base:end],base);by=dict(ordered);keys=sorted(by)
        use=set() if grp is None else {keys[j] for j in members(grp,len(keys))}
        missing=sorted({p for k,ps in ordered if k not in use for p in ps if p not in ready})
        for p in missing:ready[p]=take(rawfields,32)
        need.update(missing);bound=set(keep)
        refs={};v=BytesIO(gwire)
        for k,ps in ordered:
            if k in use and any(p not in ready for p in ps):
                continue
            refs[k]=group_ref(ps,ready);metrics['native_group_rebuilds']+=1
            if k in use:bound.update(ps)
        for k in sorted(use-refs.keys()):
            ps=by[k];refs[k]=hist.Ref(ps[0],ps[-1],len(ps),take(v,32));metrics['transmitted_groups']+=1
        if grp is None:
            group_hash=take(v,32)
        else:
            group_hash=group_desc(base,by,{k:refs[k].root for k in use})
        require(not v.read(1),'surplus proposed group fields')
        lo,hi=bisect_left(returned_partial,base),bisect_left(returned_partial,end)
        need.update(p for p in returned_partial[lo:hi] if p not in bound)
        obs=observations(parse_shape[base:end])
        root_fields.append(cut_leaf(e,base,end,rh,obs,leaf_desc(base,{p:ready[p] for p in keep}),group_hash))
        seq=[(k,SimpleNamespace(ref=refs[k])) for k,_ in ordered]
        if role=='grouped':native.append(seq)
        else:
            changes={}
            for k,item in seq:
                t=native.ends.setdefault(k,mmr.Frontier());changes[k]=typed.head(t.append_leaf(item.ref))
            genesis.write_keys(native.tree,changes)
        require(e not in aux or native.root==aux[e],'false original semantic checkpoint')
        metrics['selected_leaves']+=len(keep);metrics['selected_groups']+=len(use);metrics['missing_leaves']+=len(missing)
        base=end
    require(not rawfields.read(1),'extra fallback original hash')
    source=BytesIO(certificate[1])
    actual=cover_hash(total_epochs,range(len(root_fields)),root_fields.__getitem__,lambda a,w:take(source,32))
    require(actual==journal[52:] and not source.read(1),'different projection or selected native hash fields')
    covers=_raw_covers(pins,certified,need)
    if covers:
        require(edges and edges[0]<len(covers),'missing raw inclusion plan')
        end,active=covers[edges[0]];pr=original.Reader(edges[1:])
        original._read_raw(end,original._params(end,active),tuple(sorted(need)),active,
                           {p:ready[p] for p in need},pr);pr.done()
    else:require(not edges,'unused original raw proof')
    return tuple(tuple((p,output[p]) for p in ps) for ps in answers),dict(**metrics,
        original_size=n,signed_size=signed_size,original_bytes=total,mapper_data_bytes=used_bytes,
        raw_authenticated_positions=len(need),raw_sibling_bytes=len(edges)-bool(covers),returned_positions=len(users))
