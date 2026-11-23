"""Audit complete historical native bit-test roots, including causal bucket admission, file reopening and original windows."""

import argparse
from bisect import bisect_left,bisect_right
from collections import Counter,defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from time import process_time

from check_named_prefix_patricia import inputs,calendar,trace
from feature_patricia_archive import Directory,Disk,combine,verify,skeleton_bytes,skeleton_read
from named_prefix_patricia import Layout,Archive,LEXICAL
from packed_digit_runs import require
import named_patricia_source as source
import external_prefix_caps as caps
from two_axis_layout import Training


def pure_hash(tree):
    stack=[tree]
    while stack:
        v=stack.pop()
        if v is None or type(v) is int:continue
        if not v[0]:return False
        stack.extend(v[2:])
    return True


def alternating(training,first):
    def choose(i,axis):
        c=training.cells[i]
        if c.count==1:return c.key
        options=[v for v in c.options if v[0]==axis] or list(c.options)
        a,bit,l,r,_=options[0]
        return a,bit,choose(l,1-a),choose(r,1-a)
    return choose(training.root,first) if training.root is not None else None


def axis_cost(training,preference):
    if training.root is None:return 0
    done={}
    for i in sorted(range(len(training.cells)),key=lambda i:training.cells[i].count):
        cell=training.cells[i]
        if cell.count==1:
            done[i]=0
        else:
            options=[p for p in cell.options if p[0]==preference] or list(cell.options)
            _,_,l,r,cost=options[0]
            done[i]=cost+done[l]+done[r]
    return done[training.root]


def historical_heights(disk):
    hs=[0]
    for i in range(1,disk.leaves+disk.forks+1):
        v=disk.node(i)
        if v.head is not None:
            hs.append(0)
        else:
            require(v.left<i and v.right<i,'historical branch without a prior child')
            hs.append(1+max(hs[v.left],hs[v.right]))
    depths=[hs[disk.ptr(e)] for e in range(disk.epochs)]
    return dict(max_issued_depth=max(depths),final_depth=depths[-1])


def evaluate(case,n,width,B,area):
    rows,labels,leaves,sample,trust,_=inputs(case,n)
    dates=calendar(case,n,width)
    _,updates,views,parts,_=trace(labels,leaves,sample,trust,dates)
    area.mkdir(parents=True,exist_ok=True)
    positions=defaultdict(list)
    for i,names in enumerate(labels):
        for name in set(names):positions[name].append(i)
    common=max(positions,key=lambda k:(len(positions[k]),k))
    names_all=sorted(positions)
    small=next((i+1 for i,n in enumerate(dates) if n>=128),len(dates))
    setups=[('future',len(dates),0,'best'),('future-capped',len(dates),0,'cap'),
            ('early',small,small,'best'),('early-capped',small,small,'cap'),
            ('half',len(dates)//2,len(dates)//2,'best'),
            ('early-adaptive-tail',small,small,'tail'),('half-adaptive-tail',len(dates)//2,len(dates)//2,'tail'),
            ('alternate-literal',len(dates),0,'alt0'),('alternate-hash',len(dates),0,'alt1')]
    result=dict(raw_rows=n,signed_records=sample.signed_size,releases=len(dates),bits=B,scenarios={})
    fits={}
    for name,train_end,offset,mode in setups:
        if train_end not in fits:
            keys,events={},{}
            for i,frame in enumerate(updates[:train_end]):
                for label,k,_ in frame:
                    assert keys.setdefault(k,label)==label
                    events[k]=events.get(k,0)|(1<<i)
            before=process_time()
            train=Training(keys,events,B)
            fits[train_end]=train,process_time()-before
        train,build_seconds=fits[train_end]
        before=process_time()
        if mode.startswith('alt'):
            tree=alternating(train,int(mode[-1]))
            fit=None
        else:
            fit=train.best(train.hash_height if mode=='cap' else None)
            tree=fit.tree
        seconds=build_seconds+process_time()-before
        data=skeleton_bytes(B,tree)
        file=area/(name+'.rules')
        file.write_bytes(data)
        _,reopened=skeleton_read(file.read_bytes())
        fallback='literal' if mode=='tail' and axis_cost(train,0)<axis_cost(train,1) else 'hash'
        all_hash=pure_hash(tree) and fallback=='hash'
        head=Archive(Layout(0)) if offset or all_hash else Directory(B,reopened,fallback=fallback)
        phases=[(head,'hash' if offset or all_hash else 'local')]
        now={}
        infos=[]
        migrated=0
        for e,frame in enumerate([[],*updates]):
            if e:
                head.append(frame)
                for k,route,h in frame:now[route]=(k,route,h)
            infos.append((len(phases)-1,len(head.roots)-1))
            if offset and offset==e and not all_hash and e<len(updates):
                head=Directory(B,reopened,fallback=fallback)
                head.append(list(now.values()))
                migrated=head.leaves+head.branches
                phases.append((head,'local'))
        merged=combine(B,phases,infos)
        if fit and not offset:assert merged.branches==fit.cost
        path=area/(name+'.directory')
        with path.open('wb') as out:merged.packed(out)
        rng=Random(33)
        tally=Counter()
        golden=sha256()
        with path.open('rb') as raw:
            disk=Disk(raw,B)
            actual_heights=historical_heights(disk)
            for e,size in enumerate([0,*dates]):
                p,j=infos[e]
                assert disk.root(e)==phases[p][0].root(j)
                changed=updates[e-1] if e else []
                chosen=changed[rng.randrange(len(changed))][0] if changed else common
                guards=[(chosen,False),(common,True),(rng.choice(names_all),True),(b'never-seen-feature.invalid',False)]
                for i,(key,last) in enumerate(guards):
                    pinned=max(0,size-1) if i==2 else size
                    lo=max(0,pinned-16)
                    q=key,pinned,sample.tree.at(pinned).root,lo,pinned,last
                    history=parts.get(key,())
                    h=bisect_right(history,e,key=lambda pair:pair[0])-1
                    part=history[h][1] if h>=0 else None
                    msg=source.response(disk,e,q,part,sample.tree.at(size),rows)
                    found=source.read(disk.layout,disk.root(e),views[e],q,msg,verify_point=verify)
                    ps=positions[key];a,b=bisect_left(ps,lo),bisect_left(ps,pinned)
                    assert found==tuple((pos,rows[pos]) for pos in ps[max(a,b-1) if last else a:b])
                    golden.update(caps.encode(found));tally.update(queries=1,outputs=len(found),bytes=len(msg))
        work=dict(trained_through=dates[train_end-1],switch_after=dates[offset-1] if offset else 0,
                  future_informed=not bool(offset),fallback=fallback,layout_bytes=len(data),training_cpu=seconds,migration_requests=migrated,
                  old_new_unique_forks=merged.branches,old_new_unique_leaves=merged.leaves,
                  raw_fork_requests=sum(a.branches for a,axis in phases),raw_leaf_requests=sum(a.leaves for a,axis in phases),
                  archive_bytes=path.stat().st_size,held_root=merged.root(len(dates)).hex(),checks=tally,
                  answers=golden.hexdigest(),**actual_heights)
        if fit:work.update(optimum=fit.cost,training_height=fit.height,hash_height=train.hash_height,states=len(train.cells))
        result['scenarios'][name]=work
        (area/'verified.json').write_text(json.dumps(result,indent=2)+'\n')
        print(case,name,merged.branches,merged.leaves,path.stat().st_size,work.get('training_height'),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int)
    p.add_argument('width',type=int);p.add_argument('area',type=Path);p.add_argument('--bits',type=int,default=8192)
    args=p.parse_args();evaluate(args.case,args.n,args.width,args.bits,args.area)
