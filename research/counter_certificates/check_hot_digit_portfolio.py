"""Compare native warm/cold roots and exact interval cover to exhaustive small recursive native schedules."""

from itertools import product
from random import Random
from hot_digit_portfolio import (Event,optimal_runs,HotDigit,branch_blocks,sha_bundles,
                                 sha_optimal_runs,InsuredPrefixes)
from four_slot_archive import reload,verify
from four_slot_publisher import Geometry,Canonical
from named_prefix_patricia import Layout,Archive
from balance_radix import Head
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from check_four_slot_midstates import named,hash_prefixes


def sha_price(events,decisions):
    retained=set();cost=0
    for e,choice in zip(events,decisions,strict=True):
        bundles,prepaid=sha_bundles(e);retained.update(prepaid)
        missing=set(bundles[choice+1])-retained
        cost+=2+len(missing);retained.update(missing)
    return cost


def sha_trace(mutations,prepaid=()):
    values=list(range(4));events=[]
    for when,mask in enumerate(mutations):
        for i in range(4):
            if mask>>i&1:values[i]+=4
        terms=tuple(tuple(values[i] for i in range(4) if i!=k) for k in range(4))
        if when==0:free=prefix=prepaid
        else:
            free=tuple(i for i in events[-1].free if terms[i]==events[-1].ids[i])
            prefix=tuple(i for i in events[-1].prefix_free if terms[i][:2]==events[-1].ids[i][:2])
        events.append(Event(when,terms,free,prefix))
    return events


def check_sha():
    rng=Random(8946);cases=0
    for n in range(1,6):
        for _ in range(12):
            masks=[rng.randrange(1,16) for _ in range(n)]
            events=sha_trace(masks,(rng.randrange(4),) if cases%2 else ())
            best,choices=sha_optimal_runs(events)
            assert best==sha_price(events,list(map(choices.get,range(n))))
            assert best==min(sha_price(events,p) for p in product(range(-1,4),repeat=n))
            for policy in ('insured','insured-repeat'):
                picker=InsuredPrefixes(policy);last=-1;run=0
                for i,e in enumerate(events):
                    hit=masks[i].bit_length()-1 if masks[i].bit_count()==1 else -1
                    run=run+1 if last==hit else 1;last=hit
                    picker.select(0,e,hit,run)
                    assert picker.work<=sha_price(events[:i+1],[-1]*(i+1))
                    assert picker.work+picker.credit+picker.live[0][2]==picker.reference
            cases+=1
    hot=sha_trace([1]*40,(0,))
    picker=InsuredPrefixes('insured')
    for e in hot:picker.select(0,e,0,e.version+1)
    assert picker.work==80 and picker.reference==120
    return cases


def charge(events,choices):
    existing=set()
    score=0
    for e,j in zip(events,choices,strict=True):
        existing.update((k,e.ids[k]) for k in e.free)
        if j<0:score+=3
        else:
            token=j,e.ids[j]
            score+=2+2*(token not in existing)
            existing.add(token)
    return score


def small():
    checks=0;rng=Random(9345)
    for n in range(1,7):
        for _ in range(23):
            v=[0,0,0,0];events=[]
            for t in range(n):
                mask=rng.randrange(1,16)
                for k in range(4):
                    if mask>>k&1:v[k]+=1
                terms=tuple(tuple(v[j] for j in range(4) if j!=k) for k in range(4))
                free=tuple(j for j in range(4) if t==0 and rng.randrange(4)==0)
                if t:
                    free=tuple(j for j in events[-1].free if events[-1].ids[j]==terms[j])
                events.append(Event(t,terms,free))
            cost,picks=optimal_runs(events)
            assert charge(events,[picks[t] for t in range(n)])==cost
            assert cost==min(charge(events,path) for path in product(range(-1,4),repeat=n))
            checks+=1
    keys=[f'rt{i}'.encode() for i in range(250)]
    base=Archive(Geometry(Layout(0)));last={};states=[{}];history=[0]
    for t in range(50):
        chosen=rng.sample(keys,rng.randrange(1,22))
        edits=[]
        for k in chosen:
            old=last.get(k);h=Head(t+1,1 if old is None else old.count+1,TreeHash.leaf(k+bytes([t])))
            edits.append((k,route(k),h));last[k]=h
        base.append(edits);history.append(base.roots[-1]);states.append(last.copy())
    ref=Canonical(base,'radix4');reg=HotDigit(base,'record')
    for v in history[1:]:
        ref.store.roots.append(ref.emit(v));reg.store.roots.append(reg.emit(v))
    assert list(map(ref.store.root,range(len(history))))==list(map(reg.store.root,range(len(history))))
    lower=reg.fixed;plan={}
    sha_plan={};full_flat_cost=full_sha_cost=0
    for events in reg.events.values():
        x,pi=optimal_runs(events);lower+=x;plan.update(pi)
        y,pi=sha_optimal_runs(events);full_sha_cost+=y;sha_plan.update(pi)
        full_flat_cost+=sha_price(events,[-1]*len(events))
    ref_sha=hash_prefixes(named(ref.store))['prefix_cached_blocks']
    baseline=ref_sha-full_flat_cost
    for method in ('oracle','dual','last','repeat','funded','sha-opt','insured','insured-repeat'):
        arch=HotDigit(base,method,plan=sha_plan if method=='sha-opt' else plan)
        for v in history[1:]:
            arch.store.roots.append(arch.emit(v))
        size=branch_blocks(arch.store)
        assert size>=lower
        if method=='oracle': assert size==lower
        if method=='dual': assert size-reg.fixed-2*reg.full<=2*(lower-reg.fixed-2*reg.full)
        if method=='funded':assert size<=branch_blocks(ref.store)
        cold=reload(arch.store.packed()[0])
        cached=hash_prefixes(named(cold))['prefix_cached_blocks']
        assert cached>=baseline+full_sha_cost
        if method=='sha-opt':assert cached==baseline+full_sha_cost
        if arch.sha:
            assert arch.sha.work+baseline==cached<=ref_sha
            assert arch.sha.credit>=0
        for e,original in enumerate(states):
            for key in (*keys[::13],b'never-present'):
                assert verify(cold.layout,cold.root(e),key,cold.proof(e,key))==original.get(key)
    print(checks,'exhaustive whole-node cases,',check_sha(),'exhaustive SHA cases,',
          '8 physical policies x 51 releases x 21 historical proofs')


if __name__=='__main__':small()
