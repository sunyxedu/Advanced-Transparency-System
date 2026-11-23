"""Measure current-head publication, codebook construction and retained old roots on matched update sets."""

import argparse
from bisect import bisect_right
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
from time import process_time,perf_counter

from cochange_archive_storage import directory
from cochange_merkle_map import EMPTY,Ref,Session,node_reference
from cochange_posting_index import key_head,word
from measure_run_source_controls import large_source,source_manifest
from measure_sampled_cohort_layouts import batches
from nested_terminal import Frontier
from packed_digit_runs import require
from traffic_aware_archive import Store,Hot,Cold,Routes,MemoSession,pack_book,unpack,verify_point
from traffic_aware_merkle import Training


OUT=Path('tmp/traffic-aware-merkle-2026-11-23')
EXISTING=Path('tmp/cohort-discovery-2026-11-23')


def inputs(case):
    if case=='noisy':
        frames,cut,_=batches(32,16,8,5)
        return frames,cut,dict(origins='512-key synthetic counter with the existing actual byte heads',
                               training_early=33,warm_pre_noise=161)
    s=large_source();manifests=source_manifest(s);front={};heads={};frames=[]
    for epoch,manifest in enumerate(manifests,1):
        state=s.views['ordinary'][epoch];edits=[]
        for k,ref in manifest.rows:
            belt=front.setdefault(k,Frontier());new=belt.append_leaf(ref);before=heads.get(k);after=key_head(new)
            dates,versions=s.ordinary.versions[k];j=bisect_right(dates,state.size)-1
            require(j>=0 and versions[j].item==new,'different original typed native posting head')
            heads[k]=after;edits.append((k,before,after))
        frames.append(edits)
    return frames,3,dict(origins='real Go signed chronological records; large auxiliary dates reconstructed locally',
        training_early=3,original_records=len(s.raw),official_signed_size=s.sources['ordinary'][2],
        earlier_certified_cuts=[v.size for v in s.earlier.views['ordinary']],raw_root=s.tree.at(len(s.raw)).root.hex())


def birth_table(frames,area):
    store={};cache={};root=EMPTY;roots=[root];creations=0;known={};start=process_time()
    for epoch,rows in enumerate(frames,1):
        add=sorted(k for k,old,_ in rows if old is None)
        if add:
            sess=MemoSession(store,cache);root=sess.update(root,[(k,None,word(0)) for k in add]);creations+=sess.creations
            for k in add:
                require(k not in known,'repeated original key birth');known[k]=epoch
        roots.append(root)
    elapsed=process_time()-start;measured=directory(roots,store,grouped=False)
    refs=set();todo=list(roots)
    while todo:
        r=todo.pop()
        if r==EMPTY or r in refs:continue
        refs.add(r);l,_,_,h=store[r];todo.extend((l,h))
    order=sorted(refs,key=lambda r:r.digest);w=measured['address_bytes']
    ids={x:i for i,x in enumerate([EMPTY,*order])}
    pointer=lambda v:ids[v].to_bytes(w,'big')
    blob=bytearray(b'CCstore1'+pack('>QQQQBB',len(order),0,0,len(roots),w,1))
    for r in order:
        l,k,v,h=store[r];blob.extend(k.to_bytes(32,'big')+r.wire()+pointer(l)+pointer(h)+v)
    for r in roots:blob.extend(pointer(r))
    require(len(blob)==measured['bytes'] and sha256(blob).hexdigest()==measured['sha256'],'different original birth table')
    path=area/'births.bin';path.write_bytes(blob)
    checked,registered=restore_births(path.read_bytes())
    require(registered==roots and all(checked[x]==store[x] for x in checked),'reloaded native birth archive differs')
    for e,rows in enumerate(frames,1):
        probe=next((k for k,old,_ in rows if old is None),None)
        if probe is None:continue
        old,new=registered[e-1:e+1]
        sender=Session(store=checked)
        require(sender.find(old,probe) is None and sender.find(new,probe)==word(0),'unexpected birth state')
        receiver=Session(proof=sender.emitted)
        require(receiver.find(old,probe) is None and receiver.find(new,probe)==word(0),'invalid detached birth/absence')
        receiver.finish()
    return known,dict(bytes=len(blob),hashes=creations,blocks=3*creations,unique_terms=len(store),
                      retained_nodes=len(order),cpu_seconds=elapsed,sha256=measured['sha256'])


def restore_births(data):
    from io import BytesIO
    from native_reorder_tape import take
    r=BytesIO(data);require(take(r,8)==b'CCstore1','wrong common original-key birth archive')
    get=lambda w:int.from_bytes(take(r,w),'big')
    n,posting,groups,count,w,arity=get(8),get(8),get(8),get(8),get(1),get(1)
    require(not posting and not groups and arity==1 and 0<w<=8,'invalid native birth directory')
    values=[EMPTY];rows=[]
    for _ in range(n):
        key=get(32);v=Ref.read(take(r,41));a=get(w);b=get(w);body=take(r,8)
        require(a<=n and b<=n and body==bytes(8),'wrong birth record');values.append(v);rows.append((a,key,body,b))
    store={}
    for node,(a,key,h,b) in zip(values[1:],rows,strict=True):
        entry=values[a],key,h,values[b]
        require(node_reference(*entry)==node,'invalid historical birth proof source');store[node]=entry
    roots=[values[get(w)] for _ in range(count)];require(not r.read(1),'unused birth archive')
    return store,roots


def windows(policy,m,early,cut):
    if policy=='birth-rfc':return {}
    if policy=='future':return {1:(0,m)}
    if policy=='prefix-retro':return {1:(0,m//2)}
    if policy=='prefix-half':return {1+m//2:(0,m//2)}
    if policy=='prefix-early':return {1+early:(0,early)}
    if policy=='prefix-clean':return {1+cut:(0,cut)}
    if policy=='prefix-two':return {1+2*(early-1)+1:(0,2*(early-1)+1)}
    if policy=='prefix-sqrt':
        step=max(1,int(m**.5))
        return {step+1:(0,step)}
    if policy=='rolling':
        step=32 if m>300 else 64
        return {j+1:(j-step,j) for j in range(step,m,step)}
    raise ValueError('unknown historical training schedule')


def replay(case,method,policy,frames,births,birth,cut,metadata,area,*,alpha=Fraction(1,5),ties='lex',passes=2,
           only_existing=False,shape_builder=None,refreshes=None):
    """A custom shape_builder(Training) returns key integers in a nested binary tuple.

    Explicit refreshes map a one-based publication to a zero-based half-open
    training interval. Building from those observations is the caller's information contract.
    Existing keys outside a returned hot shape go into the regular fallback.
    """
    native=Store();hot=Hot(None,native);cold=Cold(native);history=[tuple(k for k,_,_ in v) for v in frames]
    if only_existing:history=[tuple(k for k,old,_ in v if old is not None) for v in frames]
    steps=windows(policy,len(history),metadata['training_early'],cut) if refreshes is None else dict(refreshes)
    require(all(type(e) is int and 1<=e<=len(frames) and type(a) is int and type(b) is int
                and 0<=a<=b<=len(frames) for e,(a,b) in steps.items()),'invalid traffic training interval')
    changes=[];roots=[0];now={};epochs=[];training=[];build_cpu=0;start=process_time()
    for epoch,rows in enumerate(frames,1):
        before=native.counts();timer=process_time()
        for k,old,head in rows:
            require(now.get(k)==old,'incorrect prior genuine head');now[k]=head
        refresh=steps.get(epoch)
        if refresh is not None:
            a,b=refresh;t=process_time();trainer=Training(history[a:b])
            shape=trainer.shape(method,alpha=alpha,kl_passes=passes,ties=ties) if shape_builder is None else shape_builder(trainer)
            t=process_time()-t;build_cpu+=t
            hot=Hot(shape,native);cold=Cold(native);changes.append((epoch,shape))
            require(hot.leaves.keys()<=births.keys(),'layout contains a name absent from the entire source')
            live=sorted(now,key=lambda k:(births[k],k))
            hr=hot.put((k,now[k]) for k in live if k in hot.leaves)
            cr=cold.put((k,now[k]) for k in live if k not in hot.leaves)
            training.append(dict(issued=epoch,training_start=a+1,training_end=b,training_releases=b-a,
                true_pairs=sum(len(row)*(len(row)-1)//2 for row in history[a:b]),incidences=sum(map(len,history[a:b])),
                known_layout_keys=len(hot.leaves),current_heads_scanned=len(live),seconds=t))
        else:
            if epoch==1:changes.append((1,None))
            hr=hot.put((k,h) for k,_,h in rows if k in hot.leaves)
            cr=cold.put(sorted((k,h) for k,_,h in rows if k not in hot.leaves))
        root=native.join(hr,cr) if refresh is not None or rows else roots[-1];roots.append(root)
        after=native.counts();d=[y-x for x,y in zip(before,after,strict=True)]
        epochs.append(dict(leaf_calls=d[0],join_calls=d[1],leaf_sha=d[2],join_sha=d[3],cpu=process_time()-timer))
    ns=process_time()-start
    pack_start=perf_counter();blob,stats=native.pack(roots);book=pack_book(births,changes)
    label=f'{method}-{policy}'+(f'-{ties}' if ties!='lex' else '')
    if only_existing:label+='-old'
    if method=='pairs' and alpha!=Fraction(1,5):label+=f'-a{alpha.numerator}-{alpha.denominator}'
    home=area/label;home.mkdir(exist_ok=True)
    (home/'directory').write_bytes(blob);(home/'locator').write_bytes(book)
    packed_seconds=perf_counter()-pack_start;read_start=perf_counter()
    nodes,hashes,indices=unpack((home/'directory').read_bytes());access=Routes((home/'locator').read_bytes())
    require(all(hashes[j]==native.hashes[r] for j,r in zip(indices,roots,strict=True)),'different archived release')
    audit_heads={};checked=0;path_sum=side_sum=inner_sum=0;late_inner=0
    for e,(rows,entry) in enumerate(zip(frames,epochs,strict=True),1):
        edges=set()
        for j,(k,old,new) in enumerate(rows):
            route=[] if j==0 else None
            require(access.lookup(nodes,indices,e,k,edges,route)==new,'different historical source lookup')
            if route is not None:verify_point(hashes[indices[e]],k,new,[(bit,hashes[sibling]) for bit,sibling in route])
            if old is not None:require(access.lookup(nodes,indices,e-1,k)==old,'wrong historical predecessor lookup')
            audit_heads[k]=new;checked+=1
        if rows:
            d=len(rows);joins=len(edges)-d+1;side=len(edges)-2*(d-1)
            require(0<=side and 0<=joins<=entry['join_calls'],'false updated-path union')
            inner_sum+=joins;side_sum+=side;path_sum+=len(edges);late_inner+=joins*(e>cut)
            entry.update(path_edges=len(edges),update_forks=joins,side=side)
    require(all(access.lookup(nodes,indices,len(frames),k)==h for k,h in audit_heads.items()),'different full final source')
    summed=lambda m:sum(e.get(m,0) for e in epochs)
    later=lambda m:sum(e.get(m,0) for e in epochs[cut:])
    total_sha=summed('leaf_sha')+summed('join_sha');total_calls=summed('leaf_calls')+summed('join_calls')
    result=dict(case=case,method=method,policy=policy,pair_threshold=str(alpha),ties=ties,kl_passes=passes,
        release_count=len(frames),checked_updates=checked,final_keys=len(now),checked_every_historical_root=True,
        future_information=any(b>=e for e,(_,b) in steps.items()),training_and_reconfiguration=training,coded_native=stats,
        leaf_requests=summed('leaf_calls'),join_requests=summed('join_calls'),actual_leaf_hashes=summed('leaf_sha'),
        actual_branch_hashes=summed('join_sha'),sha_calls=total_sha,sha_blocks=2*total_sha,training_only_old_heads=only_existing,
        native_calls_including_birth=total_calls+birth['hashes'],cached_hashes_including_birth=total_sha+birth['unique_terms'],
        uncached_blocks_including_birth=2*total_calls+birth['blocks'],
        sha_blocks_including_birth=2*total_sha+3*birth['unique_terms'],path_union_edges=path_sum,min_update_forks=inner_sum,
        multiproof_siblings=side_sum,requested_excess_reconfiguration_joins=summed('join_calls')-inner_sum,
        later_sha=later('leaf_sha')+later('join_sha'),later_update_forks=late_inner,training_cpu=build_cpu,
        producer_cpu_including_training=ns,archive_pack_seconds=packed_seconds,
        archive_full_validation_seconds=perf_counter()-read_start,directory_bytes=len(blob),locator_bytes=len(book),
        shared_birth_bytes=birth['bytes'],archive_excluding_locator=len(blob)+birth['bytes'],
        archive_including_locator=len(blob)+len(book)+birth['bytes'],directory_sha256=sha256(blob).hexdigest(),
        locator_sha256=sha256(book).hexdigest(),origin=metadata,per_epoch=epochs)
    (home/'results.json').write_text(json.dumps(result,indent=2)+'\n')
    print(label,inner_sum,total_calls+birth['hashes'],len(blob)+birth['bytes'],len(book),round(ns,3),flush=True)
    return result


def main(case,methods,policies,ties,passes,old,alpha):
    frames,cut,meta=inputs(case);area=OUT/case;area.mkdir(parents=True,exist_ok=True)
    births,stats=birth_table(frames,area)
    (area/'births.json').write_text(json.dumps(stats,indent=2)+'\n')
    for method in methods:
        for policy in policies:
            if policy=='birth-rfc' and method!=methods[0]:continue
            replay(case,method,policy,frames,births,stats,cut,meta,area,passes=passes,ties=ties,only_existing=old,alpha=alpha)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=('go','noisy'))
    p.add_argument('--methods',nargs='+',default=['heaviest','huffman','pairs'])
    p.add_argument('--policies',nargs='+',default=['birth-rfc','prefix-early','prefix-half','future','rolling'])
    p.add_argument('--ties',choices=['lex','reverse','first'],default='lex');p.add_argument('--kl-passes',type=int,default=2)
    p.add_argument('--old-only',action='store_true')
    p.add_argument('--alpha',type=Fraction,default=Fraction(1,5))
    a=p.parse_args();main(a.case,a.methods,a.policies,a.ties,a.kl_passes,a.old_only,a.alpha)
