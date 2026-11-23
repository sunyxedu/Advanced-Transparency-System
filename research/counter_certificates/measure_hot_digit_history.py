"""Publish original historical digit roots, reopen their archived proofs, and price actual SHA-256 states and whole windows."""

import argparse
from hashlib import sha256
import json
import zstandard
from pathlib import Path
from time import process_time

from birth_carry_digit import BirthCarry,PreviousRootCarry,decode_helpers,encode_helpers
from check_four_slot_midstates import hash_prefixes,named
from check_four_slot_windows import exercise,query_fixture
from check_four_slot_workloads import OUT as CONTROL,load
from four_slot_archive import reload,verify
from four_slot_publisher import Canonical,Geometry
import hot_digit_portfolio as models
from named_prefix_patricia import Archive,Layout,LEXICAL
from packed_digit_runs import require


OUT=Path('tmp/hot-slot-real-2026-11-23')
OFFLINE=('oracle','sha-opt')
POLICIES=('plain','direct-flat','birth-carry','previous-root','two-root-flat','flat','dual','repeat','funded','insured','insured-repeat','oracle','sha-opt')


def render(index,roots):
    index.store.roots=[index.emit(v) for v in roots]
    return index.store


def compile_layout(base,policy):
    recorder_cpu=planner_cpu=0.0;symbolic=None;flat_symbolic=None;plan=None
    if policy in OFFLINE:
        start=process_time();record=models.HotDigit(base,'record');render(record,base.roots)
        recorder_cpu=process_time()-start;start=process_time();plan={};symbolic=0;flat_symbolic=0
        optimizer=models.optimal_runs if policy=='oracle' else models.sha_optimal_runs
        for events in record.events.values():
            price,selected=optimizer(events);symbolic+=price;plan.update(selected)
            if policy=='sha-opt':
                flat_symbolic+=2*len(events)+len({models.sha_bundles(ev)[0][0] for ev in events})
        require(len(plan)==record.full,'incomplete local hot-slot schedule');planner_cpu=process_time()-start
        del record
    start=process_time()
    if policy=='plain':builder=Canonical(base,'radix4')
    elif policy in ('previous-root','two-root-flat'):builder=PreviousRootCarry(base,reuse=policy=='previous-root')
    elif policy in ('birth-carry','direct-flat'):builder=BirthCarry(base,reuse=policy=='birth-carry')
    else:builder=models.HotDigit(base,policy,plan=plan)
    store=render(builder,base.roots);build_cpu=process_time()-start
    fixed=getattr(builder,'fixed',None);insured=getattr(builder,'sha',None);live=None
    if policy=='birth-carry':
        info=encode_helpers(builder);require(builder.helpers==decode_helpers(builder,info),'unrestorable live carry directory')
        live=dict(entries=len(builder.helpers),bytes=len(info),zstd9_bytes=3+len(zstandard.ZstdCompressor(level=9).compress(info)))
    if policy=='oracle':
        require(models.branch_blocks(store)==fixed+symbolic,'whole-node optimum differs from actual verified hash work')
    return store,dict(recorder_cpu=recorder_cpu,planner_cpu=planner_cpu,emit_cpu=build_cpu,
        offline=policy in OFFLINE,optional_live_helper_map=live,full_changes=getattr(builder,'full',None),fixed_branch_blocks=fixed,
        symbolic_full_digit_charge=symbolic,symbolic_flat_full_digit_charge=flat_symbolic,
        insured_full_charge=(insured.work if insured else None),insured_flat_charge=(insured.reference if insured else None),decisions=dict(getattr(builder,'decision_counts',{})),
        final_surplus=getattr(builder,'balance',None))


def work_by_release(a,preimages):
    reached=set();prefixes=set();full=partial=0;curves=[]
    for root in a.roots:
        todo=[root]
        while todo:
            i=todo.pop()
            if not i or i in reached:continue
            reached.add(i);message=preimages[i-1][0]
            full+=(len(message)+9+63)//64;partial+=(len(message)%64+9+63)//64
            for j in range(64,len(message)+1,64):
                prefix=message[:j]
                if prefix not in prefixes:prefixes.add(prefix);partial+=1
            spec,children=a.nodes[i]
            if spec is not None:todo.extend(children)
        curves.append([full,partial])
    return curves


def benchmark(case,width,axis,policies):
    dates,frames,old_roots,origin=load(case,width);fixture=query_fixture(case,width)
    require([s.mapping for s in fixture[2]]==old_roots and [s.size for s in fixture[2][1:]]==dates,
            'source replay differs from original normalized authority')
    layout=Layout(0 if axis=='hash' else LEXICAL);start=process_time();base=Archive(Geometry(layout))
    for frame in frames:base.append(frame)
    geometry_cpu=process_time()-start;control=CONTROL/(case+str(width));refdir=control/(axis+'-radix4')
    ref=(refdir/'directory').read_bytes();held=reload(ref)
    ref_queries=json.loads((control/'full-queries.json').read_text())[axis+'-radix4']
    reference=work_by_release(held,list(named(held)))
    area=OUT/(case+str(width))/axis;area.mkdir(parents=True,exist_ok=True)
    for mode in policies:
        store,model=compile_layout(base,mode);tape,storage=store.packed()
        path=area/(mode+'.directory');path.write_bytes(tape);archive=reload(path.read_bytes())
        roots=[archive.root(i) for i in range(len(dates)+1)]
        require(roots==[store.root(i) for i in range(len(store.roots))],'different roots after loading physical archive')
        for e,frame in enumerate(frames,1):
            for name,k,h in frame:
                require(verify(layout,roots[e],name,archive.proof(e,name))==h,'incorrect newly issued posting head')
        native=list(named(archive));stats=hash_prefixes(iter(native));curves=work_by_release(archive,native)
        whole,cached=curves[-1]
        require(whole==models.branch_blocks(store)+2*len(store.leaves)==stats['whole_blocks'] and
                cached==stats['prefix_cached_blocks'],'mismatched independently recomputed native work')
        service=exercise(archive,fixture)
        require(service['returned']==ref_queries['returned'],'complete chronological answers changed')
        if mode in ('plain','direct-flat','two-root-flat','flat'):
            require(tape==ref and service==ref_queries and curves==reference,'absolute-radix baseline changed')
        excess=[a-b for (_,a),(_,b) in zip(curves,reference,strict=True)]
        if mode in ('birth-carry','previous-root'):
            control=area/'insured.directory'
            if control.exists():require(tape==control.read_bytes(),'lean ternary reuse differs from the insured native history')
            require(max(excess)<=0,'birth-only reuse overspent on a true raw prefix')
        if mode.startswith('insured'):
            require(max(excess)<=0 and excess[-1]==model['insured_full_charge']-model['insured_flat_charge'],
                    'insured prefix work disagrees with independent real SHA-256')
        if mode=='sha-opt':
            require(excess[-1]==model['symbolic_full_digit_charge']-model['symbolic_flat_full_digit_charge'],
                    'prefix optimum disagrees with independently measured full native preimages')
        if mode=='funded':require(all(a<=b for (a,_),(b,_) in zip(curves,reference,strict=True)),'whole-node fund overspent')
        result=dict(origin=origin,epochs=len(frames),changed_original_heads=sum(map(len,frames)),axis=axis,policy=mode,
            preexisting_geometry_cpu=geometry_cpu,**model,packed=storage,archive_bytes=len(tape),
            all_in_cpu_for_this_prototype=geometry_cpu+model['recorder_cpu']+model['planner_cpu']+model['emit_cpu'],
            signed_rfc_prefix=origin['raw_hash'],old_map_sequence=origin['original_native'],
            new_root_sequence=sha256(b''.join(roots)).hexdigest(),archive_sha256=sha256(tape).hexdigest(),
            publisher_sha=stats,full_service=service,cumulative_curve=curves,largest_cached_excess=max(excess),
            number_of_prefixes_exceeding_flat=sum(x>0 for x in excess))
        (area/(mode+'.json')).write_text(json.dumps(result,indent=2)+'\n')
        print(case,axis,mode,whole,cached,len(tape),round(service['mean_independent_zstd9'],1),max(excess),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=('sabre','argon','go'));p.add_argument('width',type=int)
    p.add_argument('axis',choices=('hash','lex'));p.add_argument('policies',nargs='*',default=list(POLICIES))
    a=p.parse_args();benchmark(a.case,a.width,a.axis,a.policies)
