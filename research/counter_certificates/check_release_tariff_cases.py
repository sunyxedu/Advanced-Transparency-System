"""Price the finite prospective source planner with real signed row frames, native transition objects and published artifacts."""

import argparse
from pathlib import Path
from types import SimpleNamespace
from tempfile import TemporaryDirectory
import json

import external_prefix_caps as caps
import dual_issuer_conventional as conventional
import dual_issuer_views as dual
from held_dual_suffix import DIR,SDK,bare,images,source_delta
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require
from shared_release_tariff import Stage,evaluate,schedule
from shared_window_genesis import record_tape,records


def bundle(obj):
    wire,codec=best_transport(obj);require(caps.encode(transport(wire))==caps.encode(obj),'source object changed on round trip')
    return len(wire),codec


def direct(case,n):
    if n<=128 and n!=128:return None
    if (case,n)==('go',189):dy_path=Path('tmp/cross-key-margin-2026-11-23/go189/dual/receipt')
    else:dy_path=dual.AREA/(case+str(n)+('-from-128' if (case,n)==('go',144) else ''))/'receipt'
    flat=Path('tmp/flat-sorted-source-2026-11-22');bp=flat/(case if n==128 else case+str(n))/'receipt'
    if not dy_path.is_file() and not bp.is_file():return None
    s=bare(case,n);req=[]
    rows=[]
    for i,(x,y) in enumerate(zip(s.views['ordinary'],s.views['grouped'],strict=True)):
        rows.append((i,x.size,x.raw,x.mapping,y.root))
        req.append((i,b'check-issued-source',x.size,x.raw,x.mapping,y.root,x.size,x.raw,0,0,False))
    costs={}
    if dy_path.is_file():
        c=dual.authorise(s.trust,s.images,SDK,dy_path,s.signature,s.notes);dual.verify_views(c,rows,b'')
        costs['DY']=bundle([b'DYorigin',dy_path.read_bytes()])[0]
    if bp.is_file():
        native=conventional.compact_pair(s,req);idf=flat/'approved/flat_sorted_source.id'
        conventional.verify_pair(s.trust,s.images,SDK,idf,bp,'BH',s.signature,s.notes,req,native)
        costs['BH']=bundle([b'BHorigin',bp.read_bytes(),native])[0]
    return min(costs.values()),costs


def raw_value(rows):
    sizes=[]
    for layout in range(3):
        serial=record_tape(rows,layout);require(list(records(serial,layout,len(rows)))==list(rows),'wrong immutable genesis source')
        sizes.append(bundle([b'RLorigin',layout,serial])[0])
    return min(sizes)


def verify_frames(case,c,n):
    import held_dual_suffix as native
    from check_release_source_controls import permitted
    import fork_checkpoint
    s=bare(case,n);home=DIR/(case+str(c)+'-'+str(n));sealed=dual.authorise(s.trust,s.images,SDK,permitted(case,n),s.signature,s.notes)
    _,whole,_,_=dual.build_job(s);require(sealed==whole,'incorrect genuine full calendar')
    total={'ordinary':0,'grouped':0};count=0
    for e,(x,y) in enumerate(zip(s.ordinary.states[1:],s.grouped.states[1:],strict=True),1):
        tag,size,raw,b,g=transport((home/('original-frame-'+str(e))).read_bytes())
        require(tag==b'RLframe1' and size==x.state.size and raw==list(s.raw[s.ordinary.states[e-1].state.size:size]),
                'wrong original per-release source frame')
        j=fork_checkpoint.source_journal(s.trust.policy,size,e,x.vm)
        with TemporaryDirectory() as work:
            for kind,tape,prior,end in [('ordinary',b,s.ordinary.states[e-1],x),('grouped',g,s.grouped.states[e-1],y)]:
                before,after,stats=native._native(s.trust,s.images,kind,Path(work),tape,j)
                require((before,after)==(prior,end),'original resource does not advance actual native issuance')
                total[kind]+=stats['user_cycles']
        count+=1
    (home/'tariff-frames-verified.json').write_text(json.dumps(dict(epochs=count,guest_cycles=total))+'\n');print(case,count,total)



def check(case,c,n):
    source=bare(case,n);home=DIR/(case+str(c)+'-'+str(n));sums=[];costs=[];total=0
    rows=source.views['ordinary'];pre=home/'initial'
    enrollment=json.loads((pre/'enroll.cost').read_text())['prior_acquisition']
    statewire=transport((home/'digest-only.suffix').read_bytes())
    restore=bundle([statewire[1],statewire[2]])[0]
    for e,end in enumerate(rows[1:],1):
        start=rows[e-1];old=SimpleNamespace(views={'ordinary':[start]})
        bi,_,bg,_=source_delta(old,source,e-1,e)
        encoded,_=best_transport([b'RLframe1',end.size,source.raw[start.size:end.size],bi,bg])
        f=home/('original-frame-'+str(e));f.write_bytes(encoded);decoded=transport(f.read_bytes())
        require(decoded[2]==list(source.raw[start.size:end.size]) and (decoded[3],decoded[4])==(bi,bg),'non-additive changed original frame')
        total+=len(encoded);genesis=raw_value(source.raw[:end.size]);offer=direct(case,end.size)
        sums.append(total);costs.append(dict(size=end.size,frame_bytes=len(encoded),cumulative=total,genesis_rows=genesis,
            direct=(offer[0] if offer else None),direct_artifacts=(offer[1] if offer else {}),
            restart=(enrollment if end.size==c else None)))
    idx=[x['size'] for x in costs].index(c);cohorts={}
    for count in (1,4,16,64):
        for held in ('none','digest','resident'):
            trials=[]
            # Both traces have a single earlier physically licensed restart. Enumerate all of its
            # independent service menus, rather than making a direct-only release buy the full VM handoff.
            available=costs[idx]['direct_artifacts']
            menus=[('direct',None,costs[idx]['direct'],costs[idx]['direct'] or 0)]
            if 'BH' in available:
                menus.extend([('restart-BH',enrollment,available['BH'],enrollment+available['BH']),
                              ('restart-all',enrollment,costs[idx]['direct'],enrollment+(costs[idx]['direct'] or 0))])
            for label,resume,point,upload in menus:
                stages=[]
                for j,row in enumerate(costs):
                    raw=row['cumulative'];baseline=max(0,raw-row['genesis_rows'])
                    if held!='none' and j>=idx:
                        baseline=max(baseline,sums[idx]-(restore if held=='digest' else 0))
                    weight=count if j==len(costs)-1 else 1
                    fee=row['direct'] or 0;local=row['direct'];h=None
                    if j==idx:fee,local,h=upload,point,resume
                    stages.append(Stage(raw,((baseline,weight),),local,h,fee))
                answer=schedule(stages);options=[i for i,x in enumerate(stages) if x.direct is not None or x.resume is not None]
                brute=min(evaluate(stages,[options[j] for j in range(len(options)) if m>>j&1]).cost for m in range(1<<len(options)))
                require(answer.cost==brute,'wrong actual finite source tariff');trials.append((answer.cost,label,answer))
            _,label,answer=min(trials,key=lambda v:(v[0],v[1]))
            cohorts[f'{held}-{count}']=dict(total=answer.cost,selected=[costs[i]['size'] for i in answer.selected],
                restart=[costs[i]['size'] for i in answer.restart_records],offered=label)
    (home/'tariff.json').write_text(json.dumps(dict(immutable_frames=costs,chosen=cohorts,held_only_32byte_reopen=restore,
        held_bootstrap_acquisition=enrollment,
        scope='Canonically reconstructed semantics, exact per-object tariff, installed policy and common original signatures/query delivery outside. Charge one initial service upload plus each reader delivery. Genuine later issuance and whole-package compression are separately checked in complete-controls.json.'),
        indent=2)+'\n')
    print(case,[(v['size'],v['frame_bytes'],v['direct']) for v in costs],cohorts,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('c',type=int);p.add_argument('n',type=int)
    p.add_argument('--check-frames',action='store_true');a=p.parse_args();(verify_frames if a.check_frames else check)(a.case,a.c,a.n)
