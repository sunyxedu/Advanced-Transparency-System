"""Choose exact least-cost independent source-frame encodings, with one external origin, one original issuer, and one copy per raw body."""

import checkpoint_manifest as manifest
import compact_manifest_projection as compact
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
import external_prefix_caps as caps
import licensed_record_projection as lp
from manifest_window_control import _routes
from monotone_graph import Reader
from packed_digit_runs import require
from rfc_source_batch import aligned_widths
import selective_genesis_raw as raw
import shared_window_codec as codec
import shared_window_genesis as genesis
import shared_window_genesis_head as signed


def unpack(frame):
    return codec.decode(frame) if type(frame) is bytes else frame


def candidate(job,i,positions,mode,prediction,layout):
    s=job.s;q=job.q;m=job.frames[i-1];a=m.base;b=a+m.count
    selected=set(positions);bodies={p:s.raw[p] for p in sorted(selected)}
    actual=({p for p in range(a,b)} if mode else
            {p for key in job.required if key[0]==i for p in job.groups[key]})
    public={0:job.pins[1]} if a==0 and 1 in job.pins else {}
    extra=sorted(actual-selected-public.keys())
    added={p:TreeHash.leaf(s.raw[p]) for p in extra};others=public|added
    by_hash={p:TreeHash.leaf(v) for p,v in bodies.items()}|others
    frontier=raw.frame(s.tree,a,b,job.pins,by_hash)
    if mode:
        if prediction:
            ident=('local',i,tuple(sorted(selected)))
            if ident not in job.pred:
                try:job.pred[ident]=lp.predictions(s.reader,s.wasm,s.trust.policy,sorted(selected),bodies,True)
                except (AssertionError,ValueError,RuntimeError,BrokenPipeError):job.pred[ident]=None
            predicted=job.pred[ident]
            if predicted is None:return None
        else:predicted={}
        meta=lp.patch_labels(q,job.size,set(range(a,b)),predicted,truth=s.labels)
        aux=b''
    else:
        pool=compact.Pool(_routes(q),bodies,{p:h for p,h in others.items() if p not in bodies})
        meta=varint(len(m.rows))+compact.put_rows(pool,a,m.rows,i,job.groups,job.required)
        aux=lp.encode_positions(m.count,{p-a for p in extra})
    return [int(mode)+int(prediction),lp.encode_positions(m.count,{p-a for p in bodies}),layout,genesis.record_tape(list(bodies.values()),layout),
            aux,b''.join(added[p] for p in extra),frontier,meta]


def plan(job,*,layout=2,independent_compression=False):
    output=[];choices=[];all_prices=[]
    for i,m in enumerate(job.frames,1):
        a=m.base;b=a+m.count;available=set(range(a,b));need=job.output&available
        cheapest=sorted(available-need,key=lambda p:len(job.s.raw[p]))
        selections=[('required',need),('all',available),('shortest-eighth',need|set(cheapest[:len(cheapest)//8])),
                    ('cheaper-than-digest',need|{p for p in cheapest if len(job.s.raw[p])<32})]
        candidates={};seen=set()
        for subset,selected in selections:
            t=frozenset(selected)
            if t in seen:continue
            seen.add(t)
            for name,mode,predict in [('opaque',False,False),('corrected',True,True),('explicit',True,False)]:
                f=candidate(job,i,selected,mode,predict,layout)
                if f is None:continue
                records=[job.s.raw[p] for p in sorted(selected)]
                for order in (0,1,2):
                    candidate_frame=[*f[:2],order,genesis.record_tape(records,order),*f[4:]]
                    enc=[candidate_frame,codec.encode(candidate_frame)[0]] if independent_compression else [candidate_frame]
                    value=min(enc,key=lambda v:len(caps.encode(v)))
                    cost=len(caps.encode(value))
                    candidates[(name,subset,order)]=(cost,value,len(selected))
        k,(best,y,nbody)=min(candidates.items(),key=lambda v:(v[1][0],v[0]))
        output.append(y);choices.append(dict(encoding=k[0],selection=k[1],layout=k[2],bytes=best,retained_bodies=nbody))
        all_prices.append([v[0] for v in candidates.values()])
    obj=[b'LPframe1',job.ends,output];total=sum(v['bytes'] for v in choices)
    fixed=len(caps.encode(obj))-total
    return obj,dict(choices=choices,all_prices=all_prices,additive_bytes=total,fixed_header=fixed,
                    normalized_literal=fixed+total)


def read(kind,trust,license,journal,signal,q,packet,reader,wasm,go,*,installed_raw=None):
    require(type(packet) is list and len(packet)==3 and packet[0]==b'LPframe1','unknown frame-selective original source')
    dates,frames=packet[1:];lp.licensed_dates(kind,trust,license,journal,dates)
    pins,held,_=genesis.public_request(dates,q)
    require(dates and len(dates)<trust.rules().stride and len(frames)==len(dates),'wrong licensed frame calendar')
    names=_routes(q);n=dates[-1];raw_data={};known={};witness=[];groups=[];expanded={};a=0
    for i,(end,wrapped) in enumerate(zip(dates,frames,strict=True),1):
        f=unpack(wrapped)
        require(type(f) is list and len(f)==8 and type(f[0]) is int and f[0] in (0,1,2),'bad original frame type')
        mode,retained,layout,tape,aux,hs,frontier,advice=f
        k=end-a;ids=sorted(a+p for p in lp.read_positions(k,retained));rows=genesis.records(tape,layout,len(ids));bodies=dict(zip(ids,rows,strict=True))
        raw_data.update(bodies)
        pre={0:pins[1]} if a==0 and 1 in pins else {}
        if mode:require(aux==b'','additional hidden-hash positions in replay frame');need=set(range(a,end))
        else:need={a+p for p in lp.read_positions(k,aux)}
        missing=sorted(need-bodies.keys()-pre.keys());require(type(hs) is bytes and len(hs)==32*len(missing),'wrong frame hash transcript')
        provided=pre.copy()
        for p,v in bodies.items():
            h=TreeHash.leaf(v);require(provided.setdefault(p,h)==h,'wrong public initial raw hash')
        provided.update((p,hs[32*j:32*j+32]) for j,p in enumerate(missing));known.update(provided)
        require(type(frontier) is bytes and len(frontier)%32==0,'invalid original RFC frame proof');witness.append(frontier)
        if mode:
            labels=lp.predictions(reader,wasm,trust.policy,ids,bodies,mode==2)
            labels=lp.patch_labels(q,n,set(range(a,end)),labels,wire=advice)
            local,members=lp.full_rows(labels,a,end,provided);expanded.update(((i,k),ps) for k,ps in members.items())
        else:
            pool=compact.Pool(names,bodies,{p:h for p,h in provided.items() if p not in bodies})
            r=Reader(advice);local,found=compact.get_rows(pool,a,k,compact.natural(r),i,r);r.done();expanded.update(found)
        groups.append(local);a=end
    cut=raw.read(n,dates,pins,known,b''.join(witness));a=0;literal=[]
    for b,local in zip(dates,groups,strict=True):
        at=a;parts=[]
        for w in aligned_widths(a,b):parts.append(cut.subroot(at,w));at+=w
        literal.append(manifest.Manifest(trust.policy,a,b-a,tuple(parts),local));a=b
    if installed_raw is None:signed_n,_,_=signed.read(trust.origin,cut,signal,go)
    else:
        require(not signal and installed_raw[:2]==(n,cut.root),'different pre-verified native source')
        signed_n=installed_raw[2]
    return lp.finish(kind,trust,license,journal,cut,held,q,literal,expanded,raw_data,signed_n)[0]
