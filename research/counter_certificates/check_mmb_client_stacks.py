"""Measure stateful old-root verifiers on original upstream MMB heads and signed raw traces."""

import argparse
from bisect import insort
from collections import Counter,defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from statistics import mean
from time import process_time

from check_causal_native_archive import authority
from check_realtime_forward_mmb import OUT as CAPTURE
from check_shared_window_genesis import config
from check_version_page_service import load
from ct_cold_disclosure import TreeHash
from double_mmb_proofs import keccak256
from external_prefix_caps import decode,encode
from mmb_client_native import Native,read_original_membership,recover,refresh
from mmb_client_stacks import Server,advance,attach,fields,flatten,packet,vector
from mmb_client_terms import CausalSource,Profile,Source,bootstrap_need,jump_plan,peaks
from mmb_clock_tickets import Coloring
from packed_digit_runs import require
from vindex_cold_windows import authenticate_raw


OUT=Path('tmp/mmb-client-tickets-2026-11-25')


def stats(values):
    x=sorted(values)
    return dict(total=sum(x),mean=mean(x) if x else 0,max=x[-1] if x else 0,
                p99=x[(99*len(x)-1)//100] if x else 0)


def literal_optimum(trace,capacity):
    """Exact whole-word cache on a fixed native cut, admitting computed intermediates for free."""
    last={};uses=0;proposals=[]
    for t,(requests,available) in enumerate(trace):
        for w in set(requests):
            uses+=1
            if w in last:proposals.append((last[w],t))
        for w in available:last[w]=t
    active=[];lost=0
    for start,end in sorted(proposals):
        while active and active[0]<=start:active.pop(0)
        insort(active,end)
        if len(active)>capacity:
            active.pop();lost+=1
    return uses-len(proposals)+lost


def bad(call):
    try:call()
    except (ValueError,IndexError,TypeError,KeyError):return True
    return False


def source(case,limit):
    _,dates,rows,raw,_,size,_=load(case)
    kind='go' if case.startswith('go') else case
    sig,*_=authority(case,dates)
    official=authenticate_raw(kind,len(rows),raw.at(len(rows)).root,sig,config('go' if kind=='go' else 'sabre')[-1])
    require(official==size,'wrong original signed size')
    raw_file=(CAPTURE/(case+'-f-mmb.leaves')).read_bytes()
    hs=[TreeHash.leaf(v) for v in rows]
    require(b''.join(hs)==raw_file,'signed source frames differ from original MMB inputs')
    if limit:hs=hs[:limit]
    return hs,[d for d in dates if d<=len(hs)],dict(signed_size=size,captured_rows=len(rows),
        measured_prefix=len(hs),source_wire_bytes=len(encode(sig)),raw_body_bytes=sum(map(len,rows[:len(hs)])))


def read_state(server,state,profile,src,atoms,n,pin,*,body,observe=None):
    m=state.size
    w=server.advance(n,supplied=body)
    before=profile.calls
    new,fee=advance(profile,state,n,pin,w,atoms=atoms[m:n] if body else None,observed=observe,in_place=True)
    fee['native_checks']=profile.calls-before
    fee['wire_bytes']=len(w)
    fee['aux_words']=fee['stack_value_words']+fee['old_tail_words']+fee['vector_side_words']
    fee['low_distinct_words']=len({h for v in new.held.values() for h in flatten(v) if h})
    require(new.trusted==(vector(server.tops(),len(server.stacks)) if state.sealed else tuple(server.tops())),
            'private original-to-next state diverged')
    return new,fee,w


def scenario(src,atoms,gold,layout,check_dates,seq,control,*,sealed,hist):
    n=len(atoms);srv=Server(src,layout,sealed=sealed);p=Profile(src.profile.mode)
    k=max(1,layout.lanes);s=attach(p,0,src.root(0),srv.attach(0),k,layout.local,sealed=sealed)
    main=defaultdict(list)
    jobs=[(1,2),(1,3)]
    for t in range(1,seq+1):
        s,fee,w=read_state(srv,s,p,src,atoms,t,gold(t),body=True)
        for name in ('aux_words','wire_bytes','native_checks','local_ticket_records','low_distinct_words','routing_bytes'):
            main[name].append(fee[name])
        if t==17 and w:
            require(bad(lambda:advance(p,s,t+1,gold(t+1),w,atoms=atoms[t:t+1])),'unrelated old packet accepted')
    # All terms for each historical bootstrap and sparse contact are independently bound to its original old root.
    for t in set((*check_dates,n,max(2,3*(1<<max(0,(n//3).bit_length()-1))-1))):
        if 2<=t<=n:
            for gap in (1,2,7,31,127,max(1,t//3)):
                jobs.append((max(1,t-gap),t))
    prices=[]
    for m,t in sorted(set((a,b) for a,b in jobs if 0<a<b<=n)):
        start=srv.attach(m);s=attach(p,m,gold(m),start,k,layout.local,sealed=sealed)
        if m>1:
            require(bad(lambda:attach(p,m,gold(m-1),start,k,layout.local,sealed=sealed)), 'wrong bootstrap pin accepted')
        # Keep the old held state unmodified for the raw-vs-opaque comparison.
        s2=attach(p,m,gold(m),start,k,layout.local,sealed=sealed)
        receipt=srv.advance(t,supplied=False)
        logged={}
        dst,cost=advance(p,s,t,gold(t),receipt,observed=logged)
        require(dst.trusted==(vector(srv.tops(),k) if sealed else tuple(srv.tops())),'gap stack mismatch')
        labels,vals,rear,vc,fresh=fields(receipt)
        supplied=packet(labels,vals,rear,vc,b'')
        other,physical=advance(p,s2,t,gold(t),supplied,atoms=atoms[m:t])
        require(other.trusted==dst.trusted and other.held==dst.held,'public fresh atoms changed private state')
        if fresh:
            altered=packet(labels,vals,rear,vc,bytes([fresh[0]^1])+fresh[1:])
            require(bad(lambda:advance(p,s,t,gold(t),altered)), 'altered fresh suffix accepted')
        if vals:
            buf=list(vals);v=buf[0];buf[0]=v[:-1]+bytes([v[-1]^1])
            require(bad(lambda:advance(p,s,t,gold(t),packet(labels,buf,rear,vc,fresh))), 'forged old stack accepted')
        require(bad(lambda:advance(p,s,t,gold(t-1),receipt)), 'wrong original next MMB root accepted')
        old,actual,known=control.frontier(m,t)
        peaks_added=control.peak_only(m,t)
        record=dict(m=m,n=t,gap=t-m,attach_bytes=len(start),attach_words=len(bootstrap_need(m)[1]),
                    verified_stack_words=cost['stack_value_words']+cost['old_tail_words']+cost['vector_side_words'],
                    fresh_words=cost['fresh_words'],native_control_old_words=len(old),native_control_fresh_words=len(actual),
                    compact_range_words=len(peaks_added),raw_supplied_wire=len(supplied),
                    opaque_suffix_wire=len(receipt),cone=cost['cone_nodes'],old_peak_store_words=len(peaks(m)))
        if hist:
            i=min(m-1,13);dirs,peers=control.proof(m,i)
            old_known=read_original_membership(p,m,i,atoms[i],gold(m),peers)
            nd,next_mp=control.proof(t,i)
            options={}
            bank_known={w for v in logged.values() for w in flatten(v) if w}
            for name,support in [('standalone',old_known),('cold_joint',old_known|known),('state_joint',old_known|bank_known)]:
                msg=refresh(next_mp,support);restored=recover(msg,support)
                read_original_membership(p,t,i,atoms[i],gold(t),restored)
                options[name]=len(msg)
            record['refresh_bytes']=options
        prices.append(record)
        if t<n:
            z=srv.advance(t+1,supplied=True)
            nxt,_=advance(p,dst,t+1,gold(t+1),z,atoms=atoms[t:t+1])
            require(nxt.trusted==(vector(srv.tops(),k) if sealed else tuple(srv.tops())),'gap lost the next genuine link')
    return dict(retained_lane_heads=1 if sealed else k,retained_mandatory_native_root=1,
                actual_lanes=k,low_cutoff=layout.local,sealed=sealed,sequence_count=seq,
                sequence={k:stats(v) for k,v in main.items()},gaps=prices)


def run(case,limit,seq,levels,phase,raws,dates,auth):
    n=len(raws);seq=min(n,seq)
    rng=Random(730)
    checked=sorted(set(dates[i*(len(dates)-1)//5] for i in range(6))) if dates else []
    checked.extend(rng.randrange(2,n+1) for _ in range(3))
    layouts={}
    for low in levels:
        begin=process_time();lp=Coloring(n,local=low,phases=phase)
        layouts[low]=(lp,process_time()-begin)
    modes={}
    for mode in ('forward','double'):
        atoms=raws if mode=='forward' else [keccak256(b'\0'+x) for x in raws]
        goldbytes=(CAPTURE/(case+'-f-mmb.roots') if mode=='forward' else
                   CAPTURE/'double'/(case+'-stock.roots')).read_bytes()
        profile=Profile(mode);src=CausalSource(profile);hash_cost=[]
        def gold(end):
            if not end:return bytes(32) if mode=='forward' else b''
            return goldbytes[32*(end-1):32*end]
        for end,atom in enumerate(atoms,1):
            before=profile.calls
            require(src.append(atom)==gold(end),'clean causal archive differs from the original upstream geometry/manager')
            hash_cost.append(profile.calls-before)
        offline=Source(atoms,Profile(mode));ctrl=Native(offline)
        trace=[];seq_old=[];seq_new=[]
        for t in range(1,seq+1):
            if t==1:
                trace.append(([],{atoms[0],gold(1)}));seq_old.append(0);seq_new.append(1);continue
            old,fresh,known=ctrl.frontier(t-1,t)
            trace.append((old,known|{atoms[t-1],gold(t-1),gold(t)}))
            seq_old.append(len(old));seq_new.append(len(fresh))
        results={}
        for low,(layout,planning) in layouts.items():
            for sealed in (False,True):
                outcome=scenario(src,atoms,gold,layout,checked,seq,ctrl,sealed=sealed,hist=low in (0,max(levels)))
                outcome.update(public_plan_seconds=planning,public_plan_through=layout.planned_until,public_tickets=len(layout.colors))
                results[str(low)+('-sealed' if sealed else '-heads')]=outcome
        modes[mode]=dict(all_genuine_heads=n,causal_helper_native_hash_count=stats(hash_cost),
            cold_sequence_old=stats(seq_old),cold_sequence_fresh=stats(seq_new),
            direct_literal_cache_optimal_old_word_sum={str(cap):literal_optimum(trace,cap) for cap in (0,1,2,4,6,8,12,16)},
            root_files_sha256=sha256(goldbytes[:32*n]).hexdigest(),scenarios=results)
    return dict(case=case,n=n,measured_true_dates=checked,reference=getattr(__import__('check_realtime_forward_mmb'),'COMMIT'),
                origin=auth,global_coloring_uses_complete_phases=phase,modes=modes)


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('case',choices=('sabre','argon','go49152','go'))
    cli.add_argument('--limit',type=int)
    cli.add_argument('--sequence',type=int,default=512)
    cli.add_argument('--local-widths',type=int,nargs='+',default=[0,2,8])
    cli.add_argument('--complete-phases',action='store_true')
    opts=cli.parse_args()
    raw,dates,authority_info=source(opts.case,opts.limit)
    OUT.mkdir(parents=True,exist_ok=True)
    report=run(opts.case,opts.limit,opts.sequence,opts.local_widths,opts.complete_phases,raw,dates,authority_info)
    dest=OUT/(opts.case+'-'+str(len(raw))+('-phase' if opts.complete_phases else '-cap')+'.json')
    dest.write_text(json.dumps(report,indent=2)+'\n')
    for mode,row in report['modes'].items():
        print(mode,len(raw),'cold',row['cold_sequence_old'],'cache',row['direct_literal_cache_optimal_old_word_sum'])
        for name,g in row['scenarios'].items():
            print(name,g['actual_lanes'],g['sequence']['aux_words'],g['sequence']['wire_bytes'],flush=True)
