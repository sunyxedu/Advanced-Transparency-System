"""Fit mixed Patricia routers on a stated prefix, price physical conversions, and verify old windows from disk."""

import argparse
from bisect import bisect_left,bisect_right
from collections import Counter,defaultdict
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from time import process_time

from check_named_prefix_patricia import inputs,calendar,trace,shape
from ct_balance_log import route
import external_prefix_caps as caps
from mixed_name_patricia import Profile,QueryLayout,Training
from named_prefix_patricia import Layout,Archive,Packed,LEXICAL
import named_patricia_source as source
from packed_digit_runs import require


def read_sample(rows,labels,views,parts,dates,updates,epochs,default,handles):
    positions=defaultdict(list)
    for i,names in enumerate(labels):
        for k in set(names):
            positions[k].append(i)
    popular=max(positions,key=lambda k:(len(positions[k]),k))
    names=sorted(positions)
    rnd=Random(1833)
    out=Counter()
    result=sha256()
    for e,n in enumerate([0,*dates]):
        profile,offset,header,inner=epochs[e]
        arc=handles[offset]
        stored_epoch=e if offset==0 else e-offset+1
        assert arc.root(stored_epoch)==inner
        changed = updates[e-1] if e else ()
        poskey = rnd.choice(changed)[0] if changed else popular
        for j,name in enumerate((popular,poskey,rnd.choice(names),b'mixed-router-never-seen.invalid')):
            stop=max(0,n-1) if j==2 else n
            lo,latest=max(0,stop-16),j in (0,2)
            old=parts.get(name,())
            ix=bisect_right(old,e,key=lambda x:x[0])
            point=old[ix-1][1] if ix else None
            root=default.at(n)
            q=name,stop,default.at(stop).root,lo,stop,latest
            packet=source.response(arc,stored_epoch,q,point,root,rows)
            if isinstance(profile,Profile):
                opening=profile.opening(name)
                cold=QueryLayout(name,profile.digest,opening)
                assert cold.checkpoint(inner)==header
                charged=len(caps.encode(opening))
            else:
                cold=profile
                assert inner==header
                charged=0
            values=source.read(cold,inner,views[e],q,packet)
            ps=positions[name];a,b=bisect_left(ps,lo),bisect_left(ps,stop)
            gold=tuple((p,rows[p]) for p in ps[max(a,b-1) if latest else a:b])
            assert gold==values
            result.update(caps.encode(values))
            out.update(queries=1,returned=len(values),lookup_bytes=len(packet),separate_policy_opening_bytes=charged)
    return dict(out,answers=result.hexdigest())


def experiment(case,n,width,B,area):
    rows,labels,leaves,sample,trust,_ = inputs(case,n)
    dates=calendar(case,n,width)
    frames,updates,views,parts,facts=trace(labels,leaves,sample,trust,dates)
    area.mkdir(parents=True,exist_ok=True)
    short = next((i+1 for i,v in enumerate(dates) if v>=128),len(dates))
    report = dict(records=n,updates=len(dates),signed_size=sample.signed_size,cap_bits=B,scenarios={})
    for scenario,train_to,switch,keep_height in [('full',len(dates),0,False),('full-capped',len(dates),0,True),
                    ('early-causal',short,short,False),('early-causal-capped',short,short,True),
                    ('half-causal',max(1,len(dates)//2),max(1,len(dates)//2),False)]:
        names,activity={},{}
        for e,edits in enumerate(updates[:train_to]):
            for name,k,_ in edits:
                assert names.setdefault(k,name)==name
                activity[k]=activity.get(k,0)|(1<<e)
        start=process_time()
        trained=Training(names,activity,B)
        # For these trace costs a key is born on its very first included update.
        cap=trained.tree.hash_height if keep_height and trained.tree else None
        profile,score,training_height=trained.best(cap)
        secs=process_time()-start
        profile_file=area/(scenario+'.policy')
        profile_file.write_bytes(profile.encode())
        profile=Profile.read(profile_file.read_bytes())
        all_hash = bool(profile.starts==[0] and profile.lengths==[0])
        native=Layout(0)
        selected=native if all_hash else profile
        archives={0:Archive(native if switch else selected)}
        now={}
        epochs=[]
        migration=0
        offset=0
        for e,edits in enumerate([[],*updates]):
            if e:
                arc=archives[offset]
                for name,k,h in edits:
                    now[k]=(name,k,h)
                arc.append(edits)
            arc=archives[offset]
            inner=arc.root(len(arc.roots)-1)
            header=arc.layout.checkpoint(inner) if isinstance(arc.layout,Profile) else inner
            epochs.append((arc.layout,offset,header,inner))
            if e==switch and switch and not all_hash and e<len(updates):
                offset=switch
                arc=Archive(profile)
                arc.append(list(now.values()))
                migration=arc.branches+arc.leaves
                archives[offset]=arc
        # A deployment switching after a cutoff retains its old root at that date. The
        # extra initial root in its fresh file is charged as part of the conversion.
        with ExitStack() as stack:
            handles={}
            size=0
            for off,arc in archives.items():
                dest=area/(scenario+f'-{off}.directory')
                with dest.open('wb') as output:
                    arc.packed(output)
                handles[off]=Packed(stack.enter_context(dest.open('rb')),layout=arc.layout)
                size+=dest.stat().st_size
            reads=read_sample(rows,labels,views,parts,dates,updates,epochs,sample.tree,handles)
        arcs=list(archives.values())
        direct=shape(arcs[-1])
        vals=dict(training_end=dates[train_to-1],switch_after=dates[switch-1] if switch else 0,
                  view='future-informed' if not switch else 'previously observed only',training_keys=len(names),
                  best_training_cost=score,hash_training_cost=trained.tree.hashed,
                  training_height=training_height,hash_height=trained.tree.hash_height,chosen_stops=len(profile.starts),
                  policy_digest=profile.digest.hex(),policy_bytes=profile_file.stat().st_size,training_cpu=secs,
                  meld_calls=trained.visits,archive_bytes=size,migrated_nodes=migration,
                  actual_forks=sum(a.branches for a in arcs),actual_leaves=sum(a.leaves for a in arcs),final_height=direct['max_depth'],
                  held_roots=sha256(b''.join(v[2] for v in epochs)).hexdigest(),reads=reads)
        if not switch:
            assert vals['actual_forks']==score and vals['final_height']==training_height
        report['scenarios'][scenario]=vals
        (area/'verified.json').write_text(json.dumps(report,indent=2)+'\n')
        print(case,scenario,vals['actual_forks'],vals['actual_leaves'],vals['final_height'],len(profile.starts),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('go','sabre','argon'));p.add_argument('size',type=int);p.add_argument('width',type=int)
    p.add_argument('directory',type=Path);p.add_argument('--bits',type=int,default=256)
    a=p.parse_args();experiment(a.case,a.size,a.width,a.bits,a.directory)
