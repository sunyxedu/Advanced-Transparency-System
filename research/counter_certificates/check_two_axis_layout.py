"""Independently enumerate two-axis layouts and measure them against genuine, signed publication traces."""

import argparse
from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from time import process_time

from ct_balance_log import route
import external_prefix_caps as caps
from two_axis_layout import Training,field


OUT=Path("tmp/two-axis-layout-2026-11-23")


def radix(keys,values,width,axis):
    order=sorted(keys,key=values.__getitem__)
    points=[values[k] for k in order]
    def build(lo,hi):
        if hi-lo==1:
            return order[lo]
        bit=(points[lo]^points[hi-1]).bit_length()-1
        if bit<0:
            raise ValueError("colliding ultimate addresses")
        mid=bisect_left(points,((points[lo]>>bit)|1)<<bit,lo,hi)
        return axis,width-1-bit,build(lo,mid),build(mid,hi)
    return build(0,len(order)) if order else None


def prices(tree,activity,*,preinstalled=False):
    if tree is None:
        return 0,0,[]
    costs=[]
    def visit(node):
        if type(node) is int:
            mask=activity[node]
            return mask,0 if preinstalled else (mask&-mask).bit_length()-1,0
        _,_,a,b=node
        u,bu,hu=visit(a)
        v,bv,hv=visit(b)
        mask=u|v
        first=max(bu,bv)
        # Reuse exact epoch masks to score suffixes on an already issued original prefix.
        costs.append((mask>>first)<<first)
        return mask,min(bu,bv),1+max(hu,hv)
    _,_,height=visit(tree)
    return sum(m.bit_count() for m in costs),height,costs


def has_literal(tree):
    todo=[tree]
    while todo:
        node=todo.pop()
        if type(node) is tuple:
            if node[0]==0:
                return True
            todo.extend(node[2:])
    return False


def heldout(tree,names,bits,*,canonical_hash_regions=False):
    """Keep the trained feature tests; newly seen keys enter a routed Patricia at the reached training tip."""
    plain={k:field(v,bits) for k,v in names.items()}
    hashed={k:k for k in names}
    if tree is None:
        return radix(hashed,hashed,256,1)
    pure=set()
    def skeleton(node):
        if type(node) is int:
            return True
        axis,_,a,b=node
        sa,sb=skeleton(a),skeleton(b)
        if sa and sb and axis==1:
            pure.add(id(node))
            return True
        return False
    if canonical_hash_regions:
        skeleton(tree)
    buckets=defaultdict(list)
    for key in names:
        node=tree
        while type(node) is tuple and id(node) not in pure:
            axis,bit,a,b=node
            value,width=(plain[key],bits) if axis==0 else (key,256)
            node=b if (value>>(width-1-bit))&1 else a
        handle=(1,id(node)) if type(node) is tuple else (0,node)
        buckets[handle].append(key)
    def expand(node):
        if type(node) is int or id(node) in pure:
            handle=(1,id(node)) if type(node) is tuple else (0,node)
            return radix(buckets[handle],hashed,256,1)
        axis,bit,a,b=node
        return axis,bit,expand(a),expand(b)
    return expand(tree)


def exhaustive(names,bits):
    vals={k:(field(name,bits),k) for k,name in names.items()}
    def choices(keys):
        if len(keys)==1:
            return [keys[0]]
        alternatives=[]
        for axis,width in ((0,bits),(1,256)):
            xs=[vals[k][axis] for k in keys]
            comparison=(min(xs)^max(xs)).bit_length()-1
            if comparison>=0:
                a=tuple(k for k in keys if not vals[k][axis]>>comparison&1)
                b=tuple(k for k in keys if vals[k][axis]>>comparison&1)
                alternatives.extend((axis,width-1-comparison,l,r) for l in choices(a) for r in choices(b))
        return alternatives
    return choices(tuple(names)) if names else [None]


def tests():
    rng=Random(7431)
    checks=bounded=0
    for n in range(1,9):
        for i in range(16):
            names={}
            for k in range(n):
                # Printably encoded prefixes with frequent ties, independent of deliberately shared hash prefixes.
                r=1000+11*k+rng.randrange(10)
                names[r]=bytes([rng.randrange(33,96),rng.randrange(33,96)])+str(k).encode()
            bit=(0,5,7,8,13,16)[i%6]
            acts={k:rng.randrange(1,1<<9) for k in names}
            for prior in (False,True):
                if prior:
                    acts[min(names)]=0
                tr=Training(names,acts,bit,preinstalled=prior)
                plans=exhaustive(names,bit)
                options=[prices(t,acts,preinstalled=prior)[:2] for t in plans]
                for axis in (0,1):
                    rr=tr.round_robin(axis)
                    assert (rr.cost,rr.height)==prices(rr.tree,acts,preinstalled=prior)[:2]
                for cap in [None,*range(n)]:
                    eligible=[v for v in options if cap is None or v[1]<=cap]
                    try:
                        answer=tr.best(cap)
                    except ValueError:
                        assert not eligible
                    else:
                        assert (answer.cost,answer.height)==min(eligible)==prices(answer.tree,acts,preinstalled=prior)[:2]
                        checks+=1
                        bounded+=bool(answer.work["cap_states"])
                assert tr.work["element_visits"]<=tr.work["pair_bound"]
    assert not Training({}, {}, 0).best().tree
    return dict(checked_feasible_fits=checks,nontrivial_height_fits=bounded)


def prepare(case,n,widths):
    from check_named_prefix_patricia import AREA,inputs,calendar,trace
    rows,labels,leaves,sample,trust,_=inputs(case,n)
    saved=json.loads((AREA/(case+str(n))/"results.json").read_bytes())
    for width in widths:
        ends=calendar(case,n,width)
        _,updates,views,_,_=trace(labels,leaves,sample,trust,ends)
        issued=sha256(b"".join(v.raw+v.mapping for v in views)).hexdigest()
        assert issued==saved["calendars"][str(width)]["original_raw_plus_native_map_stream_sha256"]
        assert saved["signed_prefix"]==sample.tree.at(n).root.hex()
        labels={k:name for step in updates for name,k,_ in step}
        data=[ends,list(labels.items()),[[k for _,k,_ in step] for step in updates],issued,sample.signed_size,
              trust.policy,sample.tree.at(n).root]
        (OUT/f"{case}{width}.input").write_bytes(caps.encode(data))


def measure(case,n,width,bits):
    from check_named_prefix_patricia import AREA
    from mixed_name_patricia import Training as OneSwitch
    dates,pairs,updates,issuer,signed,policy,prefix=caps.decode((OUT/f"{case}{width}.input").read_bytes())
    learned_names=dict(pairs)
    assert all(route(name)==k for k,name in learned_names.items())
    summary=json.loads((AREA/(case+str(n))/"results.json").read_bytes())
    old=summary["calendars"][str(width)]
    assert issuer==old["original_raw_plus_native_map_stream_sha256"] and prefix.hex()==summary["signed_prefix"]
    reported_hash=old["methods"]["0"]
    activity={}
    for i,step in enumerate(updates):
        for k in step:
            activity[k]=activity.get(k,0)|(1<<i)
    assert set(activity)==set(learned_names)
    baseline=radix(activity,{k:k for k in activity},256,1)
    base_cost,base_height,base_prices=prices(baseline,activity)
    assert base_cost==reported_hash["branch_hashes"] and base_height==reported_hash["final_shape"]["max_depth"]
    report=dict(raw=n,keys=len(activity),releases=len(dates),signed_size=signed,policy=policy.hex(),
                prefix=prefix.hex(),source_context=issuer,bits=bits,baseline=base_cost,baseline_height=base_height,
                source_role="signed raw prefix with genuine chronological mapper replay and reconstructed original BI roots",
                scenarios={})
    earliest=next((i+1 for i,x in enumerate(dates) if x>=128),len(dates))
    for label,cut in (("full",len(dates)),("early",earliest),("half",max(1,len(dates)//2))):
        # Fit from the chronological prefix, before making future observations available to the classifier.
        names,events={},{}
        for e,step in enumerate(updates[:cut]):
            for k in step:
                names[k]=learned_names[k]
                events[k]=events.get(k,0)|(1<<e)
        start=process_time()
        training=Training(names,events,bits)
        fit_cpu=process_time()-start
        single=OneSwitch(names,events,bits)
        alternating=[training.round_robin(a) for a in (0,1)]
        for capped in (False,True):
            cap=training.hash_height if capped else None
            start=process_time()
            fitted=training.best(cap)
            choose_cpu=process_time()-start
            one,one_cost,one_height=single.best(cap)
            assert fitted.cost<=one_cost and (cap is None or fitted.height<=cap)
            assert all(fitted.cost<=rr.cost for rr in alternating if cap is None or rr.height<=cap)
            train_hash=sum((m&((1<<cut)-1)).bit_count() for m in base_prices)
            if label=="full":
                current=fitted.tree
                single_current=radix(activity,{k:one.address(name,k) for k,name in learned_names.items()},256+bits,2)
                cost,h,masks=prices(current,activity)
                one_actual,one_final_h,one_masks=prices(single_current,activity)
                assert cost==fitted.cost and h==fitted.height and one_actual==one_cost
                tail=None; base_migration=0
                one_tail=None
                total=cost; one_total=one_actual
                regional_tail=None;regional_total=cost;regional_h=h
            else:
                current=heldout(fitted.tree,learned_names,bits)
                cost,h,masks=prices(current,activity)
                assert sum((m&((1<<cut)-1)).bit_count() for m in masks)==fitted.cost
                tail=sum((m>>cut).bit_count() for m in masks)
                single_current=radix(activity,{k:one.address(name,k) for k,name in learned_names.items()},256+bits,2)
                _,one_final_h,one_masks=prices(single_current,activity)
                one_tail=sum((m>>cut).bit_count() for m in one_masks)
                base_migration=max(0,len(names)-1)
                total=train_hash+tail+base_migration
                remains_native=bits==0 or one.starts==[0] and one.lengths==[0]
                one_total=train_hash+one_tail+(0 if remains_native else base_migration)
                regional=heldout(fitted.tree,learned_names,bits,canonical_hash_regions=True)
                _,regional_h,reg_prices=prices(regional,activity)
                assert sum((m&((1<<cut)-1)).bit_count() for m in reg_prices)==fitted.cost
                regional_tail=sum((m>>cut).bit_count() for m in reg_prices)
                regional_total=train_hash+regional_tail+(base_migration if has_literal(fitted.tree) else 0)
            name=label+("-capped" if capped else "")
            report["scenarios"][name]=dict(training_end=dates[cut-1],training_epochs=cut,training_keys=len(names),
                hash_training=train_hash,score=fitted.cost,height=fitted.height,work=fitted.work,
                score_single_switch=one_cost,height_single_switch=one_height,cap=cap,fitting_cpu=fit_cpu,
                choosing_cpu=choose_cpu,tail_forks=tail,full_recode_forks=base_migration,
                switches_paid_total_forks=total,actual_final_height=h,single_tail=one_tail,
                single_full_recode_total=one_total,single_final_height=one_final_h,
                canonical_hash_regions_tail=regional_tail,canonical_hash_regions_total=regional_total,
                canonical_hash_regions_height=regional_h,
                alternating_binary=[dict(first_axis=a,cost=rr.cost,height=rr.height) for a,rr in enumerate(alternating)],
                fitted_tree_sha256=sha256(caps.encode(fitted.tree)).hexdigest())
            print(case,width,name,fitted.cost,one_cost,total,one_total,h,fitted.work["states"],flush=True)
    return report


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("case",nargs="?",default="test",choices=("test","go","sabre","argon"))
    p.add_argument("--width",type=int)
    p.add_argument("--bits",type=int,default=256)
    p.add_argument("--prepare",action="store_true")
    args=p.parse_args()
    OUT.mkdir(parents=True,exist_ok=True)
    if args.case=="test":
        result=tests();print(json.dumps(result));stem="finite"
    else:
        size={"go":49152,"sabre":8192,"argon":24576}[args.case]
        width=args.width if args.width is not None else (0 if args.case=="go" else 128)
        if args.prepare or not (OUT/f"{args.case}{width}.input").exists():
            prepare(args.case,size,[width])
        result=measure(args.case,size,width,args.bits);stem=f"{args.case}{width}-{args.bits}"
    (OUT/(stem+".json")).write_text(json.dumps(result,indent=2)+"\n")
