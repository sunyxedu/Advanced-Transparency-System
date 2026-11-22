"""Differentially verify the finite-state tree schedule against exhaustive and independent integer optima, including original issuers."""

import argparse
from hashlib import sha256
import json
from random import Random
from time import perf_counter

from alphabetic_source import compact_claim
from check_mixed_successor_histories import authority
from check_run_large_queries import distinct_routes
from check_shared_native_histories import ROOT,querysets
from check_shared_successor import material
from check_shared_successor_cold import detached
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import extended_successor as ex
import external_prefix_caps as caps
from native_crossover_reader import carriage
import ordered_successor_replay as ordered
import shared_successor_queries as shared
import shared_window_codec as codec
from shared_window_service import pack_questions
from single_successor_index import Index
from successor_replay_optimum import cost,integer_optimum


def synthetic():
    rng=Random(398);instances=0;shared_hash=0;max_keys=0
    for j in range(58):
        n=rng.randrange(1,17);raw=[bytes([j,p]) for p in range(n)];keys=[2,5,8,11]
        if j==0:cuts=[]
        else:cuts=sorted(rng.sample([(k,p) for k in keys for p in range(n)],rng.randrange(1,4*n+1)))
        index=Index([(k,p,TreeHash.leaf(raw[p])) for k,p in cuts])
        requests={}
        for k in ([1,9,12] if j==0 else rng.sample(keys+[1,6,12],rng.randint(1,7))):
            windows=[]
            for _ in range(rng.randint(1,4)):
                a,b=sorted((rng.randrange(n+1),rng.randrange(n+1)));windows.append((a,b,bool(rng.randrange(2))))
            requests[k]=windows
        known={p:TreeHash.leaf(raw[p]) for p in range(n) if rng.random()<.25}
        problem=ex.Instance(index,requests,n,known)
        max_keys=max(max_keys,len(problem.mandatory))
        for tariff in (0,3):
            plan,truth=ordered.solve(problem,hash_price=tariff)
            other,bound=integer_optimum(problem,hash_price=tariff)
            wire,work=ex.make(problem,plan,raw,hash_price=tariff)
            assert truth['score']==cost(work,problem,tariff)==bound['score'] and bound['optimal'],(j,tariff,truth,bound)
            ans=ex.read(len(cuts),len(index.names),index.occ.root(),index.term.root(),requests,n,known,wire)
            for k,qs in requests.items():
                for lo,hi,f in qs:
                    rows=[(p,raw[p]) for name,p in cuts if name==k and lo<=p<hi]
                    assert ans[k,lo,hi,f]==tuple(rows[-1:] if f else rows)
            shared_hash+=truth.get('shared_digest_bit',False);instances+=1
    print('random independent integer matches',instances,'shared-hash lanes',shared_hash,'max present routes',max_keys,flush=True)


def restricted(ix,q,gold,cap):
    names={v[3] for v in q if v[4]<v[5]}
    positive=sorted((k for k in names if route(k) in ix.by_key),key=lambda k:(-len(ix.by_key[route(k)]),k))
    selected=set(positive[:cap]);absent=names-set(positive)
    if len(positive)<=cap:return q,gold
    out=[];ans=[];guard={};held=set()
    for row,v in zip(q,gold,strict=True):
        ref=tuple(row[:3])+tuple(row[7:])
        if row[3] in selected|absent:
            out.append(row);ans.append(v);held.add(ref)
        else:guard[ref]=row
    for ref in sorted(guard.keys()-held):
        row=guard[ref]
        out.append([*row[:3],b'independent-original-pin',0,0,False,row[-1]])
        ans.append(sha256(caps.encode(())).digest())
    return out,ans


def run(case,n):
    s,ix,bh,cert,img,bhid=material(case,n);sc=authority(s,ix,case,n,'ordinary',bh,cert,img,bhid)
    area=ROOT/(case+str(n))/'ordered-dp';area.mkdir(parents=True,exist_ok=True);report={}
    with distinct_routes():
        for name,(original,expected) in querysets(s,case,n).items():
            cap=3
            q,gold=restricted(ix,original,expected,cap)
            problem,header=shared.prepare(s,ix,'ordinary',q);entries={}
            for unit in (0,3):
                t=perf_counter();plan,found=ordered.solve(problem,hash_price=unit);dp_time=perf_counter()-t
                t=perf_counter();control,old=integer_optimum(problem,hash_price=unit);integer_time=perf_counter()-t
                assert old['optimal'] and found['score']==old['score'],(case,name,unit,old,found)
                wire,work=ex.make(problem,plan,s.raw,hash_price=unit)
                assert cost(work,problem,unit)==found['score']
                body=[*header,wire];payload=codec.encode(body)[0];answers=shared.read(sc,q,codec.decode(payload))
                assert [sha256(caps.encode(a)).digest() for a in answers]==gold
                item=dict(**found,integer_variables=old['variables'],integer_solved_nodes=old['nodes'],integer_seconds=integer_time,
                          tree_seconds=dp_time,actual_warm=len(payload),integral_lower_bound=old['lower_bound'],
                          real_key_events=sum(len(ix.by_key[k]) for k in problem.mandatory),executable_warm_sha256=sha256(payload).hexdigest())
                if cert and name=='all' and unit==0:
                    req=area/(name+'-request');req.write_bytes(codec.encode(pack_questions(q))[0])
                    envelope=[b'SCshare1',cert.read_bytes(),s.signature,[1,bh,compact_claim('ordinary',s.sources['ordinary'],q),body]]
                    z,b,_=carriage(envelope)
                    for ext,data in [('sw',z),('br',b)]:
                        dest=area/(name+'.'+ext);dest.write_bytes(data)
                        check=detached(case,'ordinary',req,dest);assert check.returncode==0 and check.stdout==caps.encode(gold),check.stderr[-1000:]
                    item.update(cold_standard=len(z),cold_brotli11=len(b))
                entries[unit]=item
            report[name]=dict(all_questions=len(original),subbatch_questions=len(q),all_original_pins=True,costs=entries)
            (area/'checked.json').write_text(json.dumps(report,indent=2)+'\n')
            print(name,len(q),entries[0],flush=True)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('case',nargs='?');cli.add_argument('n',nargs='?',type=int)
    a=cli.parse_args()
    if a.case:run(a.case,a.n)
    else:synthetic()
