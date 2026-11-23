"""Price and independently verify linked arbitrary historical publication without a second birth tree."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
from time import process_time

from measure_traffic_aware_merkle import inputs,windows
from packed_digit_runs import require
from traffic_aware_archive import Hot,Cold,pack_book
from traffic_aware_merkle import Training
from traffic_linked_directory import EMPTY,HistoricalOrder,LinkedStore,Publisher,answer,birth_permutation,decode,read,routes_with_order
from traffic_linked_transition import make,verify


OUT=Path('tmp/traffic-linked-directory-2026-11-23')


def prepare_frames(frames,cut,meta):
    publisher=Publisher();linked=[];births={};source_updates=old_splices=struck=0
    start=process_time()
    for e,rows in enumerate(frames,1):
        changed={k for k,_,_ in rows};born={k for k,h,_ in rows if h is None}
        data=publisher.advance(rows);linked.append(data);births.update((k,e) for k in born)
        source_updates+=len(rows);old_splices+=sum(k not in changed for k,_,_ in data)
        struck+=sum(k not in born and old is not None and old[0]!=new[0] for k,old,new in data)
    order=HistoricalOrder(births,len(frames));keys=sorted(births)
    require(all(publisher.live[k][0]==keys[(j+1)%len(keys)] for j,k in enumerate(keys)),'incomplete final key cycle')
    return frames,linked,births,order,cut,dict(**meta,source_updates=source_updates,
        additional_predecessor_edits=old_splices,distinct_old_gaps_struck=struck,semantic_prepare_cpu=process_time()-start)


def prepare(case):return prepare_frames(*inputs(case))


def run(case,material,method,policy,*,train_links=True,ties='lex',old_only=False,shape_builder=None,refreshes=None,birth_order='route'):
    frames,linked,births,order,cut,meta=material;store=LinkedStore();hot=Hot(None,store);cold=Cold(store)
    train=linked if train_links else frames
    activity=[tuple(k for k,old,_ in rows if not old_only or old is not None) for rows in train]
    if birth_order=='source':
        within={k:j for rows in frames for j,(k,old,_) in enumerate(rows) if old is None}
    elif birth_order=='raw' and case=='go':
        from ct_balance_log import route
        from measure_run_source_controls import large_source
        first={}
        for p,labels in enumerate(large_source().labels):
            for name in labels:first.setdefault(route(name),p)
        within={k:(first[k],k) for k in births}
    else:
        require(birth_order=='route','unknown original birth order');within={k:k for k in births}
    shape_changes=[];native_roots=[0];heads={};training=[];timer=process_time();build_cpu=0
    if refreshes is not None:steps=dict(refreshes)
    elif policy.startswith('after-'):
        stop=int(policy.rsplit('-',1)[1]);steps={stop+1:(0,stop)}
    elif policy.startswith('observe-'):
        stop=int(policy.rsplit('-',1)[1]);steps={stop:(0,stop)}
    else:steps=windows(policy,len(frames),meta['training_early'],cut)
    for e,rows in enumerate(linked,1):
        for k,old,new in rows:
            require(heads.get(k)==old,'different original linked value');heads[k]=new
        if e in steps:
            a,z=steps[e];require(0<=a<=z<=len(frames),'incorrect traffic training interval')
            t=process_time();learn=Training(activity[a:z])
            if shape_builder is not None:shape=shape_builder(learn)
            elif method=='treelet5':
                from traffic_treelet import Optimizer,signatures
                shape=learn.best_first()
                if shape is not None:
                    shape=Optimizer(shape,signatures(activity[a:z],learn.names),width=5,
                                    pruned=e==1 and z>1,protect_equal=True).best().shape
            else:shape=learn.shape(method,ties=ties)
            dt=process_time()-t
            build_cpu+=dt;shape_changes.append((e,shape));hot=Hot(shape,store);cold=Cold(store)
            require(hot.leaves.keys()<=births.keys(),'proposal has unknown leaf names')
            ordered=sorted(heads,key=lambda k:(births[k],within[k]));commands=[(k,heads[k]) for k in ordered]
            training.append(dict(at=e,from_release=a+1,through=z,read_keys=len(ordered),fit_keys=len(learn.names),cpu=dt))
        else:
            if e==1:shape_changes.append((1,None))
            commands=sorted(((k,v) for k,_,v in rows),key=lambda kv:(births[kv[0]],within[kv[0]]))
        hr=hot.put((k,v) for k,v in commands if k in hot.leaves)
        cr=cold.put((k,v) for k,v in commands if k not in hot.leaves)
        native_roots.append(store.join(hr,cr) if e in steps or commands else native_roots[-1])
    publish_cpu=process_time()-timer
    label=f'{method}-{policy}-'+('linked' if train_links else 'heads')+(f'-{ties}' if ties!='lex' else '')+('-old' if old_only else '')
    if birth_order!='route':label+='-admit-'+birth_order
    area=OUT/case/label;area.mkdir(parents=True,exist_ok=True)
    book=pack_book(births,shape_changes);(area/'routes').write_bytes(book);(area/'order').write_bytes(order.encode())
    names=sorted(births);wide,_=store.encode(native_roots,names,False);(area/'wide.archive').write_bytes(wide)
    direct,stats=store.encode(native_roots,names,True);(area/'key-id.archive').write_bytes(direct)
    pooled,_=store.encode(native_roots,names,True,pool_heads=True);(area/'values.archive').write_bytes(pooled)
    sourcefile='values.archive' if len(pooled)<len(direct) else 'key-id.archive'
    packed=(area/sourcefile).read_bytes()
    extra=birth_permutation(births,within) if birth_order!='route' else b''
    if extra:(area/'birth-order').write_bytes(extra)
    routes=routes_with_order((area/'routes').read_bytes(),(area/'birth-order').read_bytes() if extra else None)
    nodes,hashes,mass,roots=decode(packed,sorted(routes.born))
    order=HistoricalOrder.load((area/'order').read_bytes(),routes.born,len(frames))
    require([hashes[v] for v in roots]==[store.hashes[v] for v in native_roots],'divergent persisted original source roots')
    # The old/new transition receiver receives an old root, true original changes and one
    # detached proof. It cannot inspect any opaque prior entries or the archive's codebook.
    expected=EMPTY;work=Counter();maxima=Counter();checked=0;path_count=0;real_heads={}
    start=process_time()
    with (area/'transitions').open('wb') as f:
        for e,(source,update) in enumerate(zip(frames,linked,strict=True),1):
            wire=make(nodes,hashes,mass,roots,routes,e,source,update)
            f.write(pack('>I',len(wire))+wire)
            expected,paid=verify(expected,source,wire)
            require(expected==hashes[roots[e]],'unlicensed arbitrary-layout publisher state')
            work.update(paid)
            for k,v in paid.items():maxima[k]=max(maxima[k],v)
            edges=set()
            for k,_,new in update:
                require(routes.lookup(nodes,roots,e,k,edges)==new,'historical next route or head changed')
            if update:path_count+=len(edges)-len(update)+1
            for k,old,h in source:
                require(read(hashes[roots[e]],k,answer(nodes,hashes,roots,routes,order,e,k))==h,'false direct positive')
                require(read(hashes[roots[e-1]],k,answer(nodes,hashes,roots,routes,order,e-1,k))==old,
                        'false historical miss or prior head')
                real_heads[k]=h;checked+=2
            for q in (0,(1<<256)-1,int.from_bytes(sha256(pack('>Q',e)).digest(),'big')):
                require(read(hashes[roots[e]],q,answer(nodes,hashes,roots,routes,order,e,q))==real_heads.get(q),
                        'false direct circular gap')
                checked+=1
    result=dict(case=case,method=method,policy=policy,ties=ties,training_on_predecessors=train_links,old_only=old_only,
        future_information=any(z>e for e,(a,z) in steps.items()),current_batch_training=any(z==e for e,(a,z) in steps.items()),
        source=meta,epochs=len(frames),keys=len(names),
        native_leaf_requests=store.leaf_requests,native_join_requests=store.join_requests,
        attempted=store.leaf_requests+store.join_requests,memoized=len(store.leaves)+len(store.branches),
        memoized_blocks=2*(len(store.leaves)+len(store.branches)),update_forks=path_count,
        extra_reconfiguration_forks=store.join_requests-path_count,training=training,training_cpu=build_cpu,
        directory_publication_cpu=publish_cpu,transition_and_query_check_cpu=process_time()-start,
        transition=dict(work),maximum_transition=dict(maxima),archive=stats,direct_query_checks=checked,
        transitions_bytes=(area/'transitions').stat().st_size,
        retained_wide=len(wide),retained_key_ids=len(direct),retained_shared_heads=len(pooled),best_layout=sourcefile,
        locator_bytes=len(book),
        birth_order=birth_order,birth_order_bytes=len(extra),optional_fast_predecessor_index=len(order.encode()),
        all_in_key_ids=len(packed)+len(book)+len(order.encode())+len(extra),
        roots_digest=sha256(b''.join(hashes[v] for v in roots)).hexdigest(),
        archive_sha256=sha256(packed).hexdigest(),stock_linked_receipt=False)
    (area/'metrics.json').write_text(json.dumps(result,indent=2)+'\n')
    print(case,label,result['attempted'],result['memoized_blocks'],result['all_in_key_ids'],result['transitions_bytes'],flush=True)
    return result


if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('case',choices=('noisy','go'))
    a.add_argument('--methods',nargs='+',default=['heaviest','best-first']);a.add_argument('--policies',nargs='+',
        default=['birth-rfc','prefix-early','prefix-half','future','rolling'])
    a.add_argument('--heads-only',action='store_true');a.add_argument('--old-only',action='store_true')
    a.add_argument('--ties',choices=('lex','reverse','first'),default='lex')
    a.add_argument('--birth-order',choices=('route','source','raw'),default='route');opt=a.parse_args();material=prepare(opt.case)
    for method in opt.methods:
        for policy in opt.policies:
            if policy=='birth-rfc' and method!=opt.methods[0]:continue
            run(opt.case,material,method,policy,train_links=not opt.heads_only,ties=opt.ties,
                old_only=opt.old_only,birth_order=opt.birth_order)
