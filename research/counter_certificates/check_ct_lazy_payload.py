"""Check late retention, the native/companion route choice and reads under a real aggregate."""

import argparse
from base64 import b64encode
from collections import Counter
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from check_vindex_ct_signed import call, corpus, without_witness
from check_vindex_history import rejected
from ct_lazy_payload import Archive, path_words, read_adaptive
from ct_posting_gaps import raw_siblings
from ct_semantic_epoch import CountedProof, CountedSource, verify_aggregate
from ct_semantic_index import SourceIndex
from rfc_catalog_query import consistency_path


def mode_name(proof):
    if type(proof) is CountedProof:
        return 'bound'
    return 'mixed' if proof.tail is not None else 'native'


def digest_fields(proof):
    if type(proof) is CountedProof:
        p=proof.payload
        return path_words(p.key_path)+int(proof.posting is not None)+(len(p.opening.hidden) if p.opening else 0)+len(p.boundaries)
    count=path_words(proof.key_path)+(len(proof.opening.hidden) if proof.opening else 0)+len(proof.original_siblings)
    if proof.tail is not None:
        count+=path_words(proof.tail.key_path)+1+len(proof.tail.hidden)
    return count


def check_query(index,pin,key,lo,hi,latest,want,counter,force=True):
    root=index.raw.at(pin).root
    path=consistency_path(index.raw.at(index.state.size),pin)
    proof,costs=index.query(pin,key,lo,hi,latest)
    choice=mode_name(proof)
    assert digest_fields(proof)==costs[choice]==min(costs.values())
    assert read_adaptive(index.state,pin,root,key,lo,hi,latest,proof,path)==want
    counter[choice]+=1
    if force:
        for m in costs:
            if m!=choice:
                extra,_=index.query(pin,key,lo,hi,latest,mode=m)
                assert digest_fields(extra)==costs[m]
                assert read_adaptive(index.state,pin,root,key,lo,hi,latest,extra,path)==want
            counter['available_'+m]+=1
    return proof,costs


def small():
    checks=Counter()
    for n in range(1,8):
        records=[f'raw{i}'.encode() for i in range(n)]
        for mask in range(1,1<<n):
            rows=[i for i in range(n) if mask & (1<<i)]
            for factor,allowance in ((0,0),(1,2)):
                db=Archive(factor,allowance)
                for i,raw in enumerate(records):
                    db.append(raw,[b'k'] if i in rows else [])
                db.publish()
                spec=SourceIndex(records,[[b'k'] if i in rows else [] for i in range(n)])
                assert db.state.native==spec.native.root and db.state.counted==CountedSource(spec).map.root
                posting=db.by_key[b'k']
                first=posting.bound.rule.first_retained
                k=len(rows)
                exact=0 if first is None else 2*(k-first)+2*first.bit_count()-k.bit_count()
                assert len(posting.bound.nodes)==exact
                for lo in range(n+1):
                    for hi in range(lo,n+1):
                        pin=hi if (lo+hi+mask)%2 else n
                        target=tuple((p,records[p]) for p in rows if lo<=p<hi)
                        for latest in (False,True):
                            check_query(db,pin,b'k',lo,hi,latest,target[-1:] if latest else target,checks)
    return dict(checks)


def large():
    n=1<<15
    mixed_key=b'k.mixed'
    rows=list(range(4096))+list(range(8191,n,64))
    mixed=set(rows)
    db=Archive(1,2)
    for p in range(n):
        keys=[b'k.dense']
        if p in mixed:
            keys.append(mixed_key)
        if p< n//2 or p==n-1:
            keys.append(b'k.late')
        db.append(p.to_bytes(4,'big'),keys)
    db.publish()
    summary={}
    for k,listing in db.by_key.items():
        count=len(listing.positions)
        summary[k.decode()]=dict(count=count,first=listing.bound.rule.first_retained,stored=len(listing.bound.nodes),
                                 live=len(listing.bound.peaks),full_nodes=2*count-count.bit_count())
    assert summary['k.dense']['stored']==0 and summary['k.late']['stored']==2
    assert summary['k.mixed']['first']==4096
    want=tuple((p,db.records[p]) for p in rows)
    reply,costs=check_query(db,n,mixed_key,0,n,False,want,Counter())
    assert mode_name(reply)=='mixed' and reply.raw_count==4096
    assert len(reply.original_siblings)==raw_siblings(rows[:4096],n)
    pin=db.state.raw
    for bad in (replace(reply,raw_count=reply.raw_count-1),
                replace(reply,records=(b'changed',*reply.records[1:])),
                replace(reply,records=(*reply.records[:-1],b'changed')),
                replace(reply,tail=replace(reply.tail,rank=reply.tail.rank-1)),
                replace(reply,tail=replace(reply.tail,posting=bytes(32))),
                replace(reply,original_siblings=reply.original_siblings+(bytes(32),))):
        rejected(read_adaptive,db.state,n,pin,mixed_key,0,n,False,bad,())
    return dict(raw_size=n,keys=summary,available_hash_fields=costs,raw_siblings_full=raw_siblings(rows,n),
                raw_siblings_chosen=len(reply.original_siblings),bound_range_siblings=len(reply.tail.hidden),
                rejections=6)


def real(args,work,stride=1,auto_stride=False):
    r,names=corpus(args.golden)
    r,names=r[:1]*2+r+r[:1],names[:1]*2+names+names[:1]
    keys=sorted({k for row in names for k in row}|{'com.example.absent.'})
    bundle=call(args.fixture,'produce',args.wasm,dict(Records=[b64encode(x).decode() for x in r],
                Cuts=[1,2,len(r)],Keys=keys))
    trust=deepcopy(bundle['Trust'])
    trust['Output'].pop('WitnessKey')
    policy=work/'trust'
    policy.write_text(json.dumps(trust))
    packet=bundle['Packet']
    packet['Lookups']={k:without_witness(b) for k,b in packet['Lookups'].items()}
    checked=call(args.fixture,'primary-lookup',policy,packet)
    public=verify_aggregate(args.host,args.chain_id,args.receipt)
    db=Archive(0,0,stride=stride,auto_stride=auto_stride)
    for raw,row in zip(r,names):
        db.append(raw,[k.encode() for k in row])
    assert db.publish()==public and checked['Pins'][-1]==public.raw.hex()
    tally=Counter()
    for pin,h in enumerate(checked['Pins']):
        assert db.raw.at(pin).root.hex()==h
        for name in keys:
            assert checked['Lookups'][name]['Map']==public.native.hex()
            for lo in {0,pin//2,pin}:
                ans=tuple((i,r[i]) for i in range(lo,pin) if name in names[i])
                for latest in (False,True):
                    check_query(db,pin,name.encode(),lo,pin,latest,ans[-1:] if latest else ans,tally)
    return dict(tally)


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for field in ('host','receipt','fixture','wasm','golden'):
        p.add_argument('--'+field,type=Path)
    p.add_argument('--chain-id')
    args=p.parse_args()
    result=dict(small=small(),large=large())
    if args.receipt:
        with TemporaryDirectory() as tmp:
            result['real']=real(args,Path(tmp))
    print(json.dumps(result,sort_keys=True))
