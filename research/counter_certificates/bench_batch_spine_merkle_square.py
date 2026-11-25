"""Open the identical raw windows against the authors' pinned MerkleSquare core on its real occurrence calendar."""

import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_catalog_splice_source import collect
from check_matched_vindex_pages import save_report
from check_official_merkle_square_roles import OUT as UP,b64,json_answer,un,wire_answer
from compare_backward_origin import answer_hash
from compare_backward_service import unpack,wire
from compare_backward_windows import delta,runs,undelta,unruns,raw_read
from compare_backward_workload import AREA as CASES,compress
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode
import ordered_positions as ef
from packed_digit_runs import require


OUT=Path('tmp/batch-spine-merklesquare-2026-11-25')
HERE=Path(__file__).resolve()
CLEAN=(UP/'bin/clean').resolve()


def ordered(ps,bound):
    if not ps:return [0,b'']
    choices=[[0,delta(ps)],[1,runs(ps)],[2,len(ps),ef.encode(0,bound,ps)]]
    return min(choices,key=lambda x:len(encode(x)))


def restore_order(p,bound):
    if p[0]==0:return undelta(p[1],bound)
    if p[0]==1:return unruns(p[1],bound)
    require(p[0]==2 and 0<=p[1]<=bound,"incorrect old occurrence ordinals")
    return list(ef.decode(0,bound,p[1],p[2]))


def strip(q,item,raw,answer,N,n,signed):
    kind,start,proof,claims,master,mk=wire_answer(item)
    occ=[v[0] for v in claims]
    ps=[int.from_bytes(v[1][:8],'big') for v in claims]
    known={a for a,_ in answer}
    require(known<=set(ps),"official proof is missing an original requested row")
    extra=[x for x in ps if x not in known]
    shapes=min(([0,ordered(ps,n)],[1,ordered(extra,n)]),key=lambda part:len(encode(part)))
    vk=master[1][40:] if master is not None else b''
    side=[];sigs=[]
    for v,p in zip(claims,ps,strict=True):
        ref=v[1][8:40]
        require(v[1][40:]==vk and (not signed or len(vk)==32),"old owner key differs")
        if p in raw:require(raw[p]==ref,"different original bytes in native indexed answer")
        else:side.append(ref)
        if signed:sigs.append(v[2])
    first=None
    if master is not None:
        idx=next((i for i,v in enumerate(claims) if v==master),None)
        if idx is None:
            p=int.from_bytes(master[1][:8],'big')
            idx=[master[0],p,None if p in raw else master[1][8:40],master[2]]
            if p in raw:require(master[1][8:40]==raw[p],"incorrect original master raw binding")
        first=[vk,idx,mk]
    return [kind,start,proof,ordered(occ,N),shapes,b''.join(side),b''.join(sigs),first]


def expand(q,fields,raw,answer,N,n,signed):
    kind,start,proof,locations,shapes,side,sigs,first=fields
    occ=restore_order(locations,N);ps=restore_order(shapes[1],n)
    if shapes[0]==1:
        actual=[a for a,_ in answer]
        require(set(actual).isdisjoint(ps),"overlapping raw claims")
        ps=sorted([*actual,*ps])
    else:require(shapes[0]==0,"unknown ordinal source")
    vk=first[0] if first is not None else b''
    require(len(occ)==len(ps) and len(sigs)==len(ps)*64*int(signed),"incorrect signed claim tape")
    off=0;claims=[]
    for i,(p,k) in enumerate(zip(ps,occ,strict=True)):
        if p in raw:ref=raw[p]
        else:ref=side[off:off+32];off+=32
        require(len(ref)==32,"truncated official original leaf")
        claims.append([k,p.to_bytes(8,'big')+ref+vk,sigs[64*i:64*i+64]])
    require(off==len(side),"trailing original hash material")
    master=None;mk=b''
    if first is not None:
        _,v,mk=first
        if type(v) is int:master=claims[v]
        else:
            k,p,h,sig=v
            master=[k,p.to_bytes(8,'big')+(raw[p] if h is None else h)+vk,sig]
    return [kind,start,proof,claims,master,mk]


def verify(pin,ask,packet,binary,signed):
    (_,e,n,rawroot,qs)=ask;hold,N,roots=pin
    require(hold==[e,n,rawroot],"unregistered original cutoff")
    (tag,sem),common=unpack(packet)
    answers=raw_read(rawroot,n,qs,common)
    require(tag in ('msq','empty'),"wrong historical format")
    if tag=='empty':
        require(sem is None and all(q[1]==q[2] and not a for q,a in zip(qs,answers,strict=True)),"wrong empty range")
        return answers
    raw={p:TreeHash.leaf(v) for a in answers for p,v in a}
    tasks=[];rc=[]
    for q,field,truth in zip(qs,sem,answers,strict=True):
        native=expand(q,field,raw,truth,N,n,signed)
        tasks.append(dict(Q=dict(Epoch=e-1,Lo=q[1],Hi=q[2],Key=b64(q[0]),Latest=q[3]),A=json_answer(native),
                          Head=dict(Size=N,Roots=list(map(b64,roots))),Signed=signed))
        rc.append({x[0]:int.from_bytes(x[1][:8],'big') for x in native[3]})
    got=json.loads(subprocess.check_output([binary],input=json.dumps(dict(Check=tasks)).encode()))
    require(all([r[i] for i in ids]==[p for p,_ in truth] for r,ids,truth in zip(rc,got,answers,strict=True)),
            "official verified result and returned genuine records disagree")
    return answers


def run(case,signed,owners):
    records,tree,dates,labels,licensed,policy,authority=collect(case)
    folder=OUT/case/('signed' if signed else 'bare');folder.mkdir(parents=True,exist_ok=True)
    src=CASES/case;asks=decode((src/'schedule').read_bytes())
    listed=[];counts=[0]
    for p,(a,b) in enumerate(zip(labels,licensed,strict=True)):
        require(set(a)==set(b),"wrong original mapping");h=b64(TreeHash.leaf(records[p]))
        listed.extend(dict(Key=b64(k),RawPos=p,Leaf=h) for k in sorted(set(b)));counts.append(len(listed))
    flat=[dict(Epoch=e-1,Lo=a,Hi=b,Key=b64(k),Latest=l) for _,e,n,root,qs in asks for k,a,b,l in qs]
    stages=[dict(RawEnd=n,N=counts[n],RawRoot=b64(tree.at(n).root)) for n in dates]
    job=json.dumps(dict(Entries=listed,Cuts=stages,Queries=flat,Signed=signed,OwnerBudget=owners),separators=(',',':')).encode()
    with TemporaryDirectory(dir=folder) as scratch:
        resource=Path(scratch)/'resources'
        actual=json.loads(subprocess.check_output(['/usr/bin/time','-f','%M %U %S %e','-o',resource,CLEAN],
                          input=job,env=dict(os.environ,GOMAXPROCS='1')))
        rss,user,kernel,wall=map(float,resource.read_text().split())
    heads=actual.pop('Heads');queries=iter(actual.pop('Queries'));pins=[];prices=[];answers_hash=[]
    for i,q in enumerate(asks):
        _,e,n,rawroot,qs=q
        native=heads[e-1];N=counts[n]
        require(native['Size']==N and tree.at(n).root==rawroot,"different original source calendar")
        pin=[[e,n,rawroot],N,[un(v) for v in native['Roots']]];pins.append(pin)
        _,common=unpack((src/'packets'/f'{i}.rd').read_bytes())
        ans=raw_read(rawroot,n,qs,common);raw={p:TreeHash.leaf(v) for aa in ans for p,v in aa}
        sem=[]
        for req,response in zip(qs,ans,strict=True):
            control=next(queries);f=strip(req,control,raw,response,N,n,signed)
            require(expand(req,f,raw,response,N,n,signed)==wire_answer(control),"changed original upstream proof bytes")
            sem.append(f)
        if all(r[1]==r[2] for r in qs):arm='empty';sem=None
        else:arm='msq'
        raw_wire,_=compress(common,major=len(encode(common))>200000)
        packed,codec=wire(arm,sem,common,raw_wire)
        (folder/f'query-{i}').write_bytes(packed)
        prices.append(dict(epoch=e,kind=q[0],complete=len(packed),codec=codec))
        answers_hash.append(answer_hash(ans))
    require(next(queries,None) is None,"surplus native answers")
    (folder/'issued-epochs').write_bytes(encode([[v['Size'],[un(h) for h in v['Roots'] or []]] for v in heads]))
    (folder/'requests').write_bytes(encode([pins,asks,signed]))
    checked=json.loads(subprocess.check_output([sys.executable,HERE,'verify',str(folder.resolve())]))
    require(checked==answers_hash,"independent official complete responses changed")
    save_report(folder/'report.json',dict(case=case,signed=signed,original=authority,policy=policy.hex(),trials=prices,
                native=actual,physical_org_commit=json.loads((UP/'bin/identity.json').read_bytes())['pin'],
                resource=dict(cpu_s=user+kernel,wall_s=wall,rss_kib=rss)))
    print(case,signed,actual['Rows'],len(asks),[(x['kind'],x['complete']) for x in prices[-2:]],flush=True)


if __name__=='__main__':
    if sys.argv[1]=='verify':
        d=Path(sys.argv[2]);pins,qs,sign=decode((d/'requests').read_bytes())
        print(json.dumps([answer_hash(verify(p,q,(d/f'query-{i}').read_bytes(),CLEAN,sign))
                          for i,(p,q) in enumerate(zip(pins,qs,strict=True))]))
    else:run(sys.argv[1],sys.argv[2]=='signed',int(sys.argv[3]) if len(sys.argv)>3 else 32)
