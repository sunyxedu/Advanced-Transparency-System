"""Compare signed, no-mapper ordinary BI reads on unchanged Sabre and sumdb source checkpoints."""

import argparse
from hashlib import sha256
from copy import deepcopy
import json
import os
import resource
from pathlib import Path
from statistics import median
import subprocess
import sys
from bisect import bisect_left
from tempfile import TemporaryDirectory
from time import perf_counter,process_time
import zstandard

from check_byte_index_controls import formats
from check_extended_source_queries import questions,native
from check_shared_native_histories import obtain
from check_shared_window_genesis import config
from check_shared_window_service import wanted
from ct_balance_log import route
import external_prefix_caps as caps
import licensed_projection_receiver as prior
from multihead_repair_receiver import best_transport
from packed_digit_runs import require
import request_issuance_delta as delta
import shared_window_codec as codec
import shared_window_genesis_head as signed
from shared_window_service import pack_questions,read_questions
import single_posting_merkle as pat
from temporal_patricia_service import build,read,cold


OUT=Path('tmp/temporal-patricia-2026-11-23')
ORIGINAL=Path('tmp/byte-row-projection-2026-11-23')


def request(s,i,key,lo,hi,latest=False):
    v=s.views['ordinary'][i]
    return [i,v.size,v.raw,key,lo,hi,latest,v.mapping]


def historical_gaps(s):
    """Fixed public historical records, deliberately choose missing routes that encounter native skipped bits."""
    views=s.views['ordinary'];last=len(views)-1;root=s.ordinary.native[-1]
    names={route(k):k for row in s.labels for k in row}
    old={}
    for e,v in enumerate(views[1:-1],1):
        for row in s.labels[:v.size]:
            for k in row:old.setdefault(route(k),e)
    selected={};neighbors={}
    for j in range(18000):
        k=('ct-test-unlisted-'+str(j)).encode();r=route(k);v=root
        while type(v) is pat.Branch:
            if (v.anchor.key^r)>>(256-v.bit):
                if v.digest not in selected:
                    candidate=[a for a in old if (a^v.anchor.key)>>(256-v.bit)==0]
                    if candidate:
                        a=min(candidate,key=lambda a:(old[a],a));selected[v.digest]=(names[a],old[a],k)
                break
            v=v.right if pat.direction(r,v.bit) else v.left
        if type(v) is pat.Leaf and v.key in names and v.key not in old:neighbors.setdefault(v.key,k)
    gaps=[];seen=set()
    for key,e,absent in sorted(selected.values(),key=lambda x:(x[1],x[0],x[2]))[:32]:
        if (key,e) not in seen:
            gaps.append(request(s,e,key,0,views[e].size,True));seen.add((key,e))
        gaps.append(request(s,last,absent,0,views[last].size,True))
    later=[]
    for a,k in sorted(neighbors.items())[:18]:
        later.append(request(s,last-1,names[a],0,views[-2].size,False))
        later.append(request(s,last,k,0,views[-1].size,False))
    for q in (gaps,later):
        q.extend(request(s,e,b'calendar-anchor',0,0) for e in range(len(views)))
    return gaps,later


def selected_pair(s):
    """Screen actual positive/negative pairs, pricing every eligible existing root for the old key."""
    views=s.views['ordinary'];last=len(views)-1;root=s.ordinary.native[-1]
    positions={}
    for p,row in enumerate(s.labels):
        for k in set(row):positions.setdefault(k,[]).append(p)
    routes={k:route(k) for k in positions}
    options={}
    for j in range(14000):
        miss=('native-temporal-pair/'+str(j)).encode();r=route(miss);v=root
        while type(v) is pat.Branch:
            if (v.anchor.key^r)>>(256-v.bit):
                options.setdefault(v.digest,(v,miss));break
            v=v.right if pat.direction(r,v.bit) else v.left
    pool=[]
    for node,miss in options.values():
        for k,ps in positions.items():
            if (routes[k]^node.anchor.key)>>(256-node.bit):continue
            e=bisect_left([v.size for v in views],ps[0]+1)
            if e<last:pool.append((e,-len(ps),-node.anchor_depth,k,miss))
    probe=zstandard.ZstdCompressor(level=5).compress
    checked=[];seen=set()
    for e,_,_,k,miss in sorted(pool):
        if (e,k,miss) in seen:continue
        seen.add((e,k,miss));cache={};offers={False:[],True:[]};q=[
            request(s,e,k,0,views[e].size,True),request(s,last,miss,0,views[last].size,True)]
        q.extend(request(s,i,b'calendar-anchor',0,0) for i in range(len(views)))
        for cut in range(e,last+1):
            for reverse in ([0] if cut==last else [0,1]):
                for use in (False,True):
                    obj,_=build(s,q,{k:cut,miss:last},temporal=use,reverse=reverse,prepared=cache)
                    blob=caps.encode(obj);offers[use].append((len(probe(blob)),obj))
        best={u:min(v,key=lambda z:z[0]) for u,v in offers.items()}
        checked.append((best[False][0]-best[True][0],q,offers))
        if len(seen)>=120:break
    if not checked:raise ValueError('no real historical skipped-prefix candidate')
    # The final comparison covers all eligible ordinary source dates and both
    # orders on each finalist under the same public compressor.
    finalist=None
    for _,q,offers in sorted(checked,key=lambda row:-row[0])[:6]:
        prices={u:min(len(best_transport(v)[0]) for _,v in vs) for u,vs in offers.items()}
        gain=prices[False]-prices[True]
        if finalist is None or gain>finalist[0]:finalist=(gain,q,prices)
    return finalist[1],dict(screened=len(checked),all_eligible_best=finalist[2],gain=finalist[0])


def load(s,case,n,name):
    if name in ('few','all'):
        base=ORIGINAL/(case+str(n))/('ordinary-'+str(n)+'-'+name)
        req=(base/'req').read_bytes();q=read_questions(codec.decode(req))
        return q,req,(base/'expected').read_bytes()
    if name in ('sparse','popular'):q=questions(s,'ordinary',name=='popular')
    elif name=='pair':
        q,summary=selected_pair(s);print('screened original pairs',summary,flush=True)
    else:q=historical_gaps(s)[0 if name=='gaps' else 1]
    req=codec.encode(pack_questions(q))[0]
    return q,req,caps.encode([sha256(caps.encode(v)).digest() for v in wanted(s,q)])


def tests(s,q):
    seen=set();modes=['terminal','per-key','common']
    from temporal_patricia_service import shards
    tasks=shards(q);views=s.views['ordinary']
    if len(tasks)==2:
        ends=[w.size for w in views]
        eligible=[(k,bisect_left(ends,max(b for _,b,_ in v))) for k,v in tasks.items()]
        if any(i+1<len(ends) for _,i in eligible):
            (a,i),(b,j)=eligible
            modes.extend({a:k,b:l} for k in range(i,len(ends)) for l in range(j,len(ends)))
    for mode in modes:
        for seed in ((),((1,1),),((1,3),)):
            for forward in (0,1):
                for short in (False,True):
                    key=str(mode),seed,forward,short
                    if key not in seen:yield mode,seed,forward,short;seen.add(key)


def audit(case,n,name,priced):
    s=obtain(case,n);q,qwire,gold=load(s,case,n,name)
    area=OUT/(case+str(n))/name;area.mkdir(exist_ok=True,parents=True)
    (area/'req').write_bytes(qwire);(area/'expected').write_bytes(gold)
    fact=s.sources['ordinary'];cache={};rows={};choice={}
    for use in (False,True):
        ranked={}
        for mode,seed,rev,short in tests(s,q):
            packet,w=build(s,q,mode,seeds=seed,temporal=use,reverse=rev,prepared=cache,head_only=short)
            b=caps.encode(packet);stamp=sha256(b).hexdigest()
            if stamp in ranked:continue
            ans,stats=read(fact,q,packet,temporal=use)
            require(caps.encode([sha256(caps.encode(v)).digest() for v in ans])==gold,'unmatched historical answers')
            ranklen=len(best_transport(packet)[0])
            name_mode=mode if type(mode) is str else {k.hex():i for k,i in mode.items()}
            ranked[stamp]=(ranklen,len(b),packet,dict(mode=name_mode,seed=seed,reverse=rev,head_only=short,
                directory_bytes=stats['directory_bytes'],catalogue_bytes=stats['catalogue_bytes'],
                forks=sum(z['forks'] for z in w),leaves=sum(z['leaves'] for z in w),
                skipped=sum(z['cross_time_terminals'] for z in w),prefix_exclusions=sum(z['temporal_exclusions'] for z in w)))
        label='temporal' if use else 'static';choice[label]=sorted(ranked.values(),key=lambda z:z[:2])[:2]
        rows[label]=[dict(warm=v[0],plain=v[1],**v[3]) for v in sorted(ranked.values(),key=lambda z:z[:2])]
        print(case,name,label,rows[label][0],flush=True)
    (area/'warm.json').write_text(json.dumps(rows,indent=2)+'\n')
    if not priced:return
    seal=s.receipts['ordinary'].read_bytes()
    signal=signed.prove(s.trust.origin,s.signature,s.tree,n,s.notes,digest_only=True)
    results={};answers={}
    for label,table in choice.items():
        for j,(size,_,body,stats) in enumerate(table):
            full=[b'TPcold01',seal,signal,body]
            length,method,shuffle,wire,_=formats(full,1,qwire,q)
            ans,_=cold(s.trust,s.images['ordinary'],s.host,s.notes,q,wire,temporal=label=='temporal',request_wire=qwire)
            require(caps.encode([sha256(caps.encode(v)).digest() for v in ans])==gold,'wrong detached source answer')
            if label not in results or length<results[label]['cold']:
                results[label]=dict(cold=length,codec=method,permutation=shuffle,warm=size,**stats)
                (area/(label+'.cold')).write_bytes(wire)
    old=native(s,'ordinary',q)
    body=delta.packet(b'LPknownD',old[-1],s.sources['ordinary'][1].index,q,encode=True)
    full=[b'LPknownD','ordinary',seal,signal,body]
    length,method,shuffle,wire,clear=formats(full,2,qwire,q);got=prior.read_decoded(case,'ordinary',q,clear)
    require(caps.encode([sha256(caps.encode(v)).digest() for v in got])==gold,'wrong original directory control')
    (area/'original.cold').write_bytes(wire)
    results['original']=dict(cold=length,codec=method,permutation=shuffle,warm=len(best_transport(body)[0]))
    for label in choice:
        p=subprocess.run([sys.executable,Path(__file__).resolve(),'child',case,str(n),name,'--arm',label],
                         capture_output=True,check=True)
        require(p.stdout==gold,'wrong fresh source-first native result')
    results['requests']=len(q);results['seal_bytes']=len(seal);results['golden_sha256']=sha256(gold).hexdigest()
    (area/'cold.json').write_text(json.dumps(results,indent=2)+'\n');print(case,name,results,flush=True)


def original_response(case,request_wire,q,data):
    import request_dictionary_transport as dictionary
    from check_source_cut_transport import restore
    from multihead_repair_receiver import transport
    if data.startswith(dictionary.TAG):obj=caps.decode(dictionary.decode(data,request_wire,q,False)[3:])
    else:obj=transport(data)
    obj[2]=restore(obj[2])
    return prior.read_decoded(case,'ordinary',q,obj)


def child(case,n,name,arm):
    area=OUT/(case+str(n))/name;request_wire=(area/'req').read_bytes();data=(area/(arm+'.cold')).read_bytes()
    start=perf_counter();cpu=process_time();child0=resource.getrusage(resource.RUSAGE_CHILDREN)
    q=read_questions(codec.decode(request_wire))
    if arm=='original':a=original_response(case,request_wire,q,data)
    else:
        store,trust,_,_,_,notes=config(case)
        original=(store.parent/'final-binary_issuances.id').read_text().strip()
        host=Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host')
        a,_=cold(trust,original,host,notes,q,data,temporal=arm=='temporal',request_wire=request_wire)
    child1=resource.getrusage(resource.RUSAGE_CHILDREN)
    print(json.dumps(dict(wall=perf_counter()-start,python_cpu=process_time()-cpu,
        children_cpu=child1.ru_utime+child1.ru_stime-child0.ru_utime-child0.ru_stime,
        python_max_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        largest_child_rss_kib=child1.ru_maxrss)),file=sys.stderr)
    sys.stdout.buffer.write(caps.encode([sha256(caps.encode(v)).digest() for v in a]))


def fresh(case,n,name):
    area=OUT/(case+str(n))/name;gold=(area/'expected').read_bytes()
    store,_,_,_,_,notes=config(case);public=[store/'trust',store.parent/'final-binary_issuances.id',notes,
        Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host')]
    arms=[k for k in ('static','temporal','original') if (area/(k+'.cold')).is_file()]
    trace={k:[] for k in arms}
    allowed=sorted(os.sched_getaffinity(0));requested={'go':59,'sabre':61}[case]
    core=requested if requested in allowed else allowed[0 if case=='go' else -1]
    with TemporaryDirectory() as tmp:
        wd=Path(tmp)
        for f in [*public,area/'req',*[area/(k+'.cold') for k in arms]]:
            dest=wd/f;dest.parent.mkdir(exist_ok=True,parents=True);dest.symlink_to(f.resolve())
        for i in range(3):
            for arm in arms[i:]+arms[:i]:
                env={**os.environ,'RAYON_NUM_THREADS':'1','OMP_NUM_THREADS':'1','GOMAXPROCS':'1'}
                env.pop('RISC0_DEV_MODE',None)
                p=subprocess.run(['taskset','-c',str(core),sys.executable,Path(__file__).resolve(),'child',case,str(n),name,'--arm',arm],
                                 cwd=wd,env=env,capture_output=True)
                if p.returncode:raise ValueError(p.stderr.decode())
                require(p.stdout==gold,'fresh public-only verified results changed')
                trace[arm].append(json.loads(p.stderr))
    result={k:dict(wall_seconds=[x['wall'] for x in vals],median_wall=median(x['wall'] for x in vals),
        median_total_cpu=median(x['python_cpu']+x['children_cpu'] for x in vals),
        python_max_rss_kib=max(x['python_max_rss_kib'] for x in vals),
        largest_child_rss_kib=max(x['largest_child_rss_kib'] for x in vals),core=core) for k,vals in trace.items()}
    (area/'public-only.json').write_text(json.dumps(result,indent=2)+'\n');print(result)


def exhaustive(case,n):
    s=obtain(case,n);q,req,gold=load(s,case,n,'all');area=OUT/(case+str(n))/'all';area.mkdir(parents=True,exist_ok=True)
    body,work=build(s,q,'terminal')
    term=signed.prove(s.trust.origin,s.signature,s.tree,n,s.notes,digest_only=True)
    packet,codec_name=best_transport([b'TPcold01',s.receipts['ordinary'].read_bytes(),term,body])
    (area/'req').write_bytes(req);(area/'expected').write_bytes(gold);(area/'temporal.cold').write_bytes(packet)
    a,_=cold(s.trust,s.images['ordinary'],s.host,s.notes,q,packet,request_wire=req)
    require(caps.encode([sha256(caps.encode(v)).digest() for v in a])==gold,'exhaustive original answers changed')
    report=dict(questions=len(q),wire=len(packet),codec=codec_name,original_directory=work,sha256=sha256(gold).hexdigest())
    (area/'all.json').write_text(json.dumps(report,indent=2)+'\n');print(report)


def negative(case,n):
    from multihead_repair_receiver import wire
    s=obtain(case,n);q,_,_=load(s,case,n,'few')
    body,_=build(s,q,'per-key');signal=signed.prove(s.trust.origin,s.signature,s.tree,n,s.notes,digest_only=True)
    seal=s.receipts['ordinary'].read_bytes();results={}
    def attempt(label,subject,qs=q):
        try:cold(s.trust,s.images['ordinary'],s.host,s.notes,qs,wire(subject))
        except ValueError as e:results[label]=str(e)
        else:raise AssertionError(label+' accepted')
    def flip(b,pos):
        return b[:pos]+bytes([b[pos]^1])+b[pos+1:]
    full=[b'TPcold01',seal,signal,body]
    x=deepcopy(full);x[1]=flip(x[1],111);attempt('damaged original stock seal',x)
    x=deepcopy(full);x[3][3]=flip(x[3][3],len(x[3][3])-1);attempt('damaged issuance history',x)
    x=deepcopy(full);p=x[3][4];i=next(j for j,v in enumerate(p) if len(v)>4);p[i]=flip(p[i],len(p[i])//2)
    attempt('damaged native directory material',x)
    x=deepcopy(full);x[3][6]=flip(x[3][6],len(x[3][6])-1);attempt('damaged original record payload',x)
    qs=[list(r) for r in q]
    for r in qs:
        if r[0]==q[-1][0]:r[-1]=flip(r[-1],3)
    attempt('false held native application root',full,qs)
    qs=[list(r) for r in q]
    for r in qs:
        if r[1]==q[-1][1]:r[2]=flip(r[2],1)
    attempt('false held original raw root',full,qs)
    empty=[request(s,0,b'genesis',0,0)];packet,_=build(s,empty)
    ans,_=cold(s.trust,s.images['ordinary'],s.host,s.notes,empty,wire([b'TPcold01',seal,signal,packet]))
    require(ans==((),),'incorrect genesis query')
    (OUT/(case+str(n))/'negative.json').write_text(json.dumps(results,indent=2)+'\n');print(results)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('audit','child','fresh','exhaustive','negative'))
    p.add_argument('case',choices=('go','sabre'));p.add_argument('n',type=int)
    p.add_argument('cohort',choices=('few','all','sparse','popular','gaps','neighbors','pair'))
    p.add_argument('--price',action='store_true');p.add_argument('--arm',choices=('static','temporal','original'))
    args=p.parse_args()
    if args.action=='child':child(args.case,args.n,args.cohort,args.arm)
    elif args.action=='fresh':fresh(args.case,args.n,args.cohort)
    elif args.action=='exhaustive':exhaustive(args.case,args.n)
    elif args.action=='negative':negative(args.case,args.n)
    else:audit(args.case,args.n,args.cohort,args.price)
