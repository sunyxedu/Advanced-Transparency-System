"""Compare packed native range/gap roots at original releases, with signed-source recoding where available."""

import argparse
from bisect import bisect_left
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
from types import SimpleNamespace

import check_shared_window_service as small
from compact_snapshot_hash import compact
from ct_balance_log import route
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import flat_sorted_source as authority
from original_extension_indexes import build_case
from pascal_packed_archive import PackedArchive
import pascal_packed_archive_link as link
from pascal_range_index import Layout,parameters
import shared_window_codec as codec
from snapshot_hash_archive import Archive,read
from sorted_batch_edit import generate,verify


def prices(view,head,qs,raw):
    if hasattr(view,'resolve'):
        view=type(view)(view.archive,head)
    plain=view.prove(qs,raw)
    packed=compact(head,qs,plain)
    wire,_=codec.encode(packed)
    result=read(head,qs,codec.decode(wire))
    cost=dict(hidden=sum(isinstance(t,list) and t[0]==0 for t in plain[1]),
                       joins=sum(t==2 for t in plain[1]),wire=len(wire),
                       metadata_and_hashes=len(packed[1])+len(packed[2]))
    if hasattr(view,'reconstruction_joins'):
        cost['cold_prover_internal_joins']=view.reconstruction_joins
    return result,cost


def statistics(rows):
    out={}
    if rows:
        for k in rows[0]:
            values=[r[k] for r in rows]
            out[k]=dict(min=min(values),median=median(values),max=max(values),sum=sum(values))
    return out


def packed_modes(chunk=False):
    if chunk:
        from pascal_chunk_archive import ChunkArchive
        return {'residual':ChunkArchive(),'residual-eager':ChunkArchive(eager=True)}
    return {'range':PackedArchive(), 'adjacent':PackedArchive('adjacent'),
            'range-4':PackedArchive(groups=4),'range-16':PackedArchive(groups=16)}


def geometry(root,resolve=lambda n:n):
    worst_range=prefix=0
    def visit(n,l,r):
        nonlocal worst_range,prefix
        n=resolve(n)
        if n.left is None:
            prefix=max(prefix,r)
            worst_range=max(worst_range,prefix+l)
            return 0,0,0
        a,b,u=visit(n.left,l+1,r)
        x,y,v=visit(n.right,l,r+1)
        return 1+a,1+y,1+max(u,v,b+x)
    gap=visit(root,0,0)[-1] if root else 0
    return dict(worst_gap_joins=gap,worst_interval_hidden=worst_range)


def live_history(archive):
    if hasattr(archive,'storage'):
        return archive.storage()
    seen=set()
    internal=0
    todo=[h.page for h in archive.heads if h.page is not None]
    while todo:
        p=todo.pop()
        if p not in seen:
            seen.add(p)
            if p.left is not None:
                internal+=1
                todo.extend((p.left,p.right))
    return dict(retained_native_nodes=len(seen),retained_native_internal=internal,
                latest_geometry_nodes=2*(archive.capacity if archive.mode=='range' else archive.blocks)-1,
                latest_slot_capacity=archive.capacity)


def native_source(case,end,folder,chunk=False):
    s=build_case(case,end)
    base=Archive()
    material=authority.Material(s,base)
    source=Path('tmp/flat-sorted-source-2026-11-22')
    image=(source/'approved/flat_sorted_source.id').read_text().strip()
    file=source/(case+str(end))/'receipt'
    signed={}
    for kind in ('ordinary','grouped'):
        prior=verified_journal(s.host,s.images[kind],s.receipts[kind])
        context=authority.cold(kind,s.trust,image,file,s.images[kind],prior,s.signature,s.host,s.notes)
        for i,h in enumerate(base.heads):
            issuance=s.ordinary.issuance(i) if kind=='ordinary' else s.grouped.issued(i)
            native=authority.read_native_cut(context,*material.opening(i),issuance)
            assert (h.size,h.count,h.digest)==(native.size,native.count,native.digest)
            if i in signed:
                assert signed[i]==native
            signed[i]=native
    groups=[[] for _ in base.heads]
    for q in s.requests['ordinary']:
        k=route(q[3])
        groups[q[0]].append((k,*q[4:7]))
    gold=small.load(s.graph,'answers')
    expected={((q[0],route(q[3]),*q[4:7])):g for q,g in zip(s.requests['ordinary'],gold,strict=True)}
    modes=packed_modes(chunk)
    output={}
    contents=[]
    for i,values in enumerate(material.records,1):
        contents.extend(values)
        native=signed[i]
        mb=base.snapshot(i)
        static=Layout(contents)
        sh=SimpleNamespace(size=native.size,count=static.count,digest=static.digest)
        peers={'old-bplus':(mb,native),'static-pascal':(static,sh)}
        for name,a in modes.items():
            head=a.publish(native.size,values)
            fresh=a.snapshot(i)
            same=link.build(mb,fresh)
            actual=link.read(native,same)
            assert actual==(head.count,head.digest)
            # Cross-check that the endpoint can also be certified by a pair of ordered insertions.
            j=i-1
            while j>0 and signed[j].count==native.count:
                j-=1
            delta=[row for batch in material.records[j:i] for row in batch]
            prior=base.snapshot(j)
            primary=generate(prior,mb,delta)
            migrant=generate(prior,fresh,delta)
            assert verify(signed[j],native.size,delta,primary)==(native.count,native.digest)
            assert verify(signed[j],native.size,delta,migrant)==actual
            (folder/f'{name}-{i}.source').write_bytes(same)
            peers[name]=(fresh,head)
            metric=geometry(head.page,getattr(fresh,'resolve',lambda n:n))
            if name=='range':
                assert metric['worst_interval_hidden']<=sum(parameters(a.capacity))
            if chunk:
                assert metric['worst_interval_hidden']<=a.phase.height
            output.setdefault(i,dict(raw_size=native.size,postings=native.count,issuance={}))[name]=dict(
                original_rebracket_bytes=len(same),two_edit_bytes=72*len(delta)+len(primary)+len(migrant),
                native_source_sha256=sha256(same).hexdigest(),**metric)
        # Deterministic evenly spaced unique original questions, preserving their actual old pin.
        unique=sorted(set(groups[i]))
        which=sorted({unique[len(unique)*j//min(64,len(unique))] for j in range(min(64,len(unique)))})
        for name,(view,head) in peers.items():
            results=[]
            for q in which:
                got,cost=prices(view,head,[q],s.raw)
                assert sha256(caps.encode(got[0])).digest()==expected[(i,*q)]
                results.append(cost)
            output[i]['issuance'][name]=dict(queries=len(which),prices=statistics(results))
    if chunk:
        assert [h.digest for h in modes['residual'].heads]==[h.digest for h in modes['residual-eager'].heads]
    return dict(case=case,raw_size=end,approved_flat_sha256=sha256(file.read_bytes()).hexdigest(),
                approved_issuer_roles=['ordinary','grouped'],cuts=output,
                writers={k:dict(releases=a.work,storage=live_history(a)) for k,a in modes.items()},
                old_bplus=base.work,full_rebuild_native_joins=sum(max(0,h.count-1) for h in base.heads))


def large(chunk=False):
    import check_scaled_go_trace as source
    from check_snapshot_hash_archive import source_frames
    from scaled_go_direct_source import CALENDAR
    from shared_window_service import read_questions
    folder=Path('tmp/go-scaled-direct-2026-11-22')
    raw,tree,labels,bank,views,_,_=source.build(folder,save=False)
    frames=source_frames(raw,labels,CALENDAR)
    del bank
    archives={'old-bplus':Archive(),**packed_modes(chunk)}
    for size,items in zip(CALENDAR,frames,strict=True):
        for a in archives.values():
            a.publish(size,items)
    ends=[0,*CALENDAR]
    workloads={}
    contents={}
    for name in ('certified-128-dense','previous-210','mixed-256','tip-single'):
        qs=read_questions(codec.decode((folder/name/'request').read_bytes()))
        gold=caps.decode((folder/name/'golden').read_bytes())
        assert all(tree.at(q[1]).root==q[2] and views[q[0]].mapping==q[-1] for q in qs)
        normalized=[(route(q[3]),q[4],q[5],q[6]) if q[4]<q[5] else (route(q[3]),0,0,q[6]) for q in qs]
        indices={'earliest':bisect_left(ends,max(q[2] for q in normalized)),'latest':len(CALENDAR)}
        row={}
        for where,i in indices.items():
            peers={k:(a.snapshot(i),a.heads[i]) for k,a in archives.items()}
            if i not in contents:
                static=Layout([v for batch in frames[:i] for v in batch])
                contents[i]=static,SimpleNamespace(count=static.count,digest=static.digest,size=ends[i])
            peers['static-pascal']=contents[i]
            metrics={}
            for k,(v,h) in peers.items():
                found,cost=prices(v,h,normalized,raw)
                assert [sha256(caps.encode(ans)).digest() for ans in found]==gold
                metrics[k]=cost
            row[where]=dict(raw_size=ends[i],postings=archives['old-bplus'].heads[i].count,prices=metrics)
        workloads[name]=row
    if chunk:
        assert [h.digest for h in archives['residual'].heads]==[h.digest for h in archives['residual-eager'].heads]
    return dict(case='go49152',raw_size=len(raw),signed_raw_records=len(tree.rows) if hasattr(tree,'rows') else len(raw),
                historically_approved_original_raw_sizes=[0,16,20,128],replayed_release_count=len(CALENDAR),
                full_rebuild_native_joins=sum(max(0,h.count-1) for h in archives['old-bplus'].heads),
                workloads=workloads,writers={k:dict(releases=a.work,storage=live_history(a) if k!='old-bplus'
                                                      else a.storage()) for k,a in archives.items()})


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre','large'))
    p.add_argument('end',type=int,nargs='?')
    p.add_argument('--chunk',action='store_true')
    p.add_argument('--output',type=Path,default=Path('tmp/pascal-packed-archive-2026-11-22'))
    args=p.parse_args()
    folder=args.output/(args.case+str(args.end or '')+('-residual' if args.chunk else ''))
    folder.mkdir(parents=True,exist_ok=True)
    result=large(args.chunk) if args.case=='large' else native_source(args.case,args.end,folder,args.chunk)
    (folder/'checked.json').write_text(json.dumps(result,sort_keys=True)+'\n')
    print(folder/'checked.json')
