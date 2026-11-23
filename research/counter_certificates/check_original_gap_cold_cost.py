"""Measure a cold original SHA-gap proof and fully observed native/Wasm readers on identical signed inputs."""

import argparse
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import resource
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns,sleep

from bench_temporal_native_source import process_tree_memory
from build_raw_gap_guest import HOST
from check_interleaved_cold_cost import answer_wire,cpu,scratch_size
from check_shared_window_genesis import config
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from multihead_repair_receiver import transport
from packed_digit_runs import require
import partial_raw_gap_service as gaps
from partial_wasm_guard import ROOT,sparse_evaluate
import shared_window_codec as request_codec
import shared_window_genesis as genesis
from shared_window_service import read_questions

OUT=Path('tmp/original-gap-cold-cost-2026-11-23')
ENTRY=Path(__file__).resolve()
METHODS=('literal-wasm','literal-gcc','gap-gcc')


def source_area(case,n):
    if (case,n)==('go',144):return ROOT/'go144/b0'
    require(case=='sabre' and n in (464,1024,2048),'unknown official sample')
    return ROOT/('sabre'+str(n))/('p3657' if n==464 else 'p1000000')


def names(case,n):
    cohorts=('sparse','all') if case=='go' else ('few','all') if n==464 else ('sparse','popular')
    return [(role,cohort,(role+'-'+str(n)+'-'+cohort) if n in (144,464) else role+'-'+cohort)
            for role in ('ordinary','grouped') for cohort in cohorts]


@contextmanager
def elapsed_patch(module,label,record):
    original=getattr(module,label)
    def measure(*args,**kwargs):
        start=perf_counter_ns()
        try:return original(*args,**kwargs)
        finally:
            calls,nanos=record.get(label,(0,0))
            record[label]=(calls+1,nanos+perf_counter_ns()-start)
    setattr(module,label,measure)
    try:yield
    finally:setattr(module,label,original)


def child(case,role,method):
    # Approved executables, original request and chosen incoming wire are the only per-trial inputs.
    area=Path('input')
    marker=Path('reading')
    marker.touch()
    initial=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    begin_cpu=cpu();begin=perf_counter_ns()
    _,trust,_,wasm,vm,notes=config(case)
    dates=caps.decode((area/'dates').read_bytes());q=read_questions(request_codec.decode((area/'req').read_bytes()))
    pins,issued,n=genesis.public_request(dates,q)
    require(dates and n==dates[-1],'wrong requested native source extent')
    side=area/'wire'
    data=side.read_bytes();packet=transport(data)
    parsed=perf_counter_ns()
    phases={}
    if method=='literal-wasm':
        tag,sig,calendar,k,tape=packet
        require(tag==b'RGfull01' and calendar==dates,'malformed complete original evidence')
        rows=genesis.records(tape,k,n)
        ans,stats=genesis.read_rows(trust,role,dates,q,sig,rows,vm,wasm,notes,through_terminal=True,transport_batch=256)
        total=sum(map(len,rows))
        work=dict(source_rows=n,external_signed_size=stats['external_signed_size'],masked_bytes=0,
                  supplied_mapper_bytes=total,raw_bytes=total,receipt_bytes=0,return_patch_bytes=0,gaps=0)
    else:
        guard=Path('installed/guard').resolve()
        profile=json.loads(Path('installed/guard-profile').read_bytes())
        require(profile['policy']==trust.policy.hex() and sha256(guard.read_bytes()).hexdigest()==profile['sha256'],
                'wrong approved GCC observer')
        if method=='literal-gcc':
            tag,sig,calendar,k,tape=packet
            require(tag==b'RGfull01' and calendar==dates,'wrong original literal guard input')
            rows=genesis.records(tape,k,n)
            leaves=[TreeHash.leaf(row) for row in rows]
            t=perf_counter_ns()
            original,signed=gaps.raw_context(trust,dates,q,sig,leaves,notes)
            phases['raw_context']=(1,perf_counter_ns()-t)
            t=perf_counter_ns()
            labels=sparse_evaluate(guard,[(len(v),[(0,v)] if v else []) for v in rows])
            phases['sparse_evaluate']=(1,perf_counter_ns()-t)
            t=perf_counter_ns()
            ans,_=gaps.answer(trust,role,dates,q,original,leaves,labels,rows.__getitem__)
            phases['answer']=(1,perf_counter_ns()-t)
            total=sum(map(len,rows))
            work=dict(source_rows=n,external_signed_size=signed,masked_bytes=0,supplied_mapper_bytes=total,
                      raw_bytes=total,receipt_bytes=0,return_patch_bytes=0,gaps=0)
        else:
            tag=packet[0]
            require(method=='gap-gcc' and tag==(b'RGlog001' if case=='go' else b'RGpage01'),
                    'wrong original gap source')
            approved=Path('installed/guest-id').read_text().strip()
            with elapsed_patch(gaps,'verified_journal',phases),elapsed_patch(gaps,'raw_context',phases),\
                    elapsed_patch(gaps,'sparse_evaluate',phases),elapsed_patch(gaps,'answer',phases):
                ans,work=gaps.read(trust,role,dates,q,packet,approved,Path('installed/stock-verifier').resolve(),
                                   guard,notes,sparse=True)
            work['raw_bytes']=work['supplied_mapper_bytes']+work['masked_bytes']
            work['return_patch_bytes']=sum(len(x[1]) for x in packet[6])
            require(phases.get('verified_journal',(0,))[0]==int(bool(work['gaps'])),
                    'missing genuine proof check or unused receipt')
    done=perf_counter_ns();done_cpu=cpu()
    rss=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    child_rss=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    marker.rename('verified')
    encoded=answer_wire(ans)
    rendered=perf_counter_ns();render_cpu=cpu()
    unique={p:v for response in ans for p,v in response}
    assert all(isinstance(x,bytes) for x in unique.values())
    Path('returned').write_bytes(encoded)
    Path('digests').write_bytes(caps.encode([sha256(caps.encode(x)).digest() for x in ans]))
    print(json.dumps(dict(verify_ns=done-begin,cpu_seconds=done_cpu-begin_cpu,wire_decode_through_ns=parsed-begin,
          output_inclusive_ns=rendered-begin,output_inclusive_cpu=render_cpu-begin_cpu,end_ns=done,
          self_hwm_kib=rss,initial_self_hwm_kib=initial,largest_completed_child_hwm_kib=child_rss,
          wire_bytes=len(data),request_count=len(q),raw_pins=len(pins),auxiliary_pins=len(issued),
          output_refs=sum(map(len,ans)),unique_output_bytes=sum(map(len,unique.values())),unique_output_positions=len(unique),
          output_sha256=sha256(encoded).hexdigest(),gold_sha256=sha256(Path('digests').read_bytes()).hexdigest(),
          phases=phases,work=work)))


def installed_paths(case):
    store,trust,_,wasm,vm,go=config(case)
    guard=ROOT/case/'guard-sparse'
    return {store/'trust':store/'trust',wasm:wasm,vm:vm,go:go,ROOT/'raw-sha.so':ROOT/'raw-sha.so',
            Path('installed/guard'):guard/'check',Path('installed/guard-profile'):guard/'profile.json',
            Path('installed/stock-verifier'):HOST,Path('installed/guest-id'):ROOT/('raw-gap.id' if case=='go' else 'raw-gap-pages.id')}


def same(a,b):
    with a.open('rb') as left,b.open('rb') as right:
        while True:
            block=left.read(65536)
            if block!=right.read(65536):return False
            if not block:return True


def measure(case,role,method,folder,core,dest,*,make_reference=False):
    choice=folder/('wire' if method=='gap-gcc' else 'raw-control')
    with TemporaryDirectory() as td:
        wd=Path(td);scratch=wd/'work';scratch.mkdir()
        links=installed_paths(case)|{Path('input/dates'):folder/'dates',Path('input/req'):folder/'req',Path('input/wire'):choice}
        for link,source in links.items():
            path=wd/link;path.parent.mkdir(exist_ok=True,parents=True);path.symlink_to(source.resolve(strict=True))
        env={**os.environ,'TMPDIR':str(scratch),'PYTHONDONTWRITEBYTECODE':'1','RAYON_NUM_THREADS':'1',
             'GOMAXPROCS':'1','OPENBLAS_NUM_THREADS':'1','OMP_NUM_THREADS':'1'}
        env.pop('RISC0_DEV_MODE',None)
        command=['taskset','-c',str(core),sys.executable,ENTRY,'worker',case,'--role',role,'--method',method]
        started=perf_counter_ns()
        with (wd/'stdout').open('w') as output,(wd/'stderr').open('w') as errors:
            p=subprocess.Popen(command,cwd=wd,env=env,stdout=output,stderr=errors)
            high=tmp_high=disk_high=samples=0
            while p.poll() is None:
                if (wd/'reading').exists():
                    high=max(high,process_tree_memory(p.pid))
                    logical,physical=scratch_size(scratch,p.pid)
                    tmp_high=max(tmp_high,logical);disk_high=max(disk_high,physical);samples+=1
                sleep(.01)
        if p.returncode:raise RuntimeError((wd/'stderr').read_text())
        info=json.loads((wd/'stdout').read_bytes())
        require(same(wd/'digests',folder/'expected'),'different original per-question answers')
        reference=dest/'ground-truth-bodies'
        if make_reference:
            require(method=='literal-wasm','reference must use the original Wasm interpreter')
            if not reference.exists():
                reference.write_bytes((wd/'returned').read_bytes())
        require(reference.is_file() and same(wd/'returned',reference),'different original bytes, positions or order')
        info.update(launch_to_verification_seconds=(info.pop('end_ns')-started)*1e-9,
                    sampled_tree_pss_kib=high,observed_scratch_bytes=tmp_high,scratch_allocated_bytes=disk_high,
                    pss_samples=samples)
        return info


def independently_ready(case,n,area,folders):
    if case!='go':
        verified=area/'native.verified'
        if not verified.is_file() or not (area/'native.receipt').is_file():
            return False
        require(verified.read_bytes()==(area/'native.journal').read_bytes(),'different verified source journal')
    report=json.loads((area/'packets.json').read_bytes())
    for _,_,path in folders:
        entry=report[path]
        if 'cold_bytes' not in entry or not (area/path/'wire').is_file():
            return False
        require((area/path/'wire').stat().st_size==entry['cold_bytes'],'incomplete original cold transport')
        require(entry['receipt_bytes']==((area/'native.receipt').stat().st_size if case!='go' else 0),
                'actual receipt/transport size mismatch')
    return True


def audit_received(case,n,area,folder):
    # Decode the complete received transports for certification accounting outside the timed reader.
    page=transport((folder/'wire').read_bytes())
    raw=transport((folder/'raw-control').read_bytes())
    dates=caps.decode((folder/'dates').read_bytes())
    require(raw[0]==b'RGfull01' and raw[1]==page[1] and raw[2]==page[-1]==dates and dates[-1]==n,
            'audited packets have different original signed controls')
    expected=(area/'native.receipt').read_bytes() if case!='go' else b''
    require(page[3]==expected,'incoming stock receipt differs from the originally verified artifact')
    original=genesis.records(raw[4],raw[3],n)
    total=sum(map(len,original))
    source=[gaps.sparse_opened(v,terms=page[0]==b'RGpage01') for v in page[2]]
    require(len(source)==n and all(r.n==len(v) and r.digest==TreeHash.leaf(v)
            for r,v in zip(source,original,strict=True)),'a received sparse leaf differs from its literal original')
    visible=sum(len(chunk) for r in source for _,chunk in r.chunks)
    spans=sum(len(r.chunks) for r in source)
    base64=sum(4*((len(v)+2)//3) for v in original)
    groups=[b-a for a,b in zip([0,*dates[:-1]],dates,strict=True)]
    # Native sparse ABI = two leading u32, two u32 per row, then two u32 per copied chunk.
    # Wasm host receives a JSON array of base64 strings and a newline per transport call.
    ipc={'gap-gcc':8+8*n+8*spans+visible,
         'literal-gcc':8+8*n+8*sum(bool(v) for v in original)+total,
         'wasm-ordinary':base64+4*n+sum((v+255)//256 for v in groups),
         'wasm-grouped':base64+4*n+len(groups)}
    return total,sha256(expected).hexdigest() if expected else None,ipc


def generation(case,n,area):
    if case=='go':return dict(receipt_needed=False)
    result=dict(receipt_needed=True,receipt_bytes=(area/'native.receipt').stat().st_size,
                source_job_bytes=(area/'native.job').stat().st_size,
                original_guest_id=(ROOT/'raw-gap-pages.id').read_text().strip(),
                public_journal_sha256=sha256((area/'native.verified').read_bytes()).hexdigest())
    # Both files are from the same recorded stock execute/prove sequence. This is the
    # shared-host interval between artifacts, not an isolated proving-engine CPU time.
    recorded=(area/'native.receipt').stat().st_mtime_ns-(area/'native.executed').stat().st_mtime_ns
    if recorded>=0:result['recorded_execute_to_receipt_seconds']=recorded*1e-9
    log=area/('run.log' if n==464 else 'prove.log')
    if log.is_file():
        matches=list(re.finditer(r'user_cycles=(\d+) total_cycles=(\d+) segments=(\d+) receipt_bytes=(\d+)',log.read_text()))
        if matches:
            u,t,s,b=map(int,matches[-1].groups())
            require(b==result['receipt_bytes'],'different logged stock proof size')
            result.update(user_cycles=u,total_padded_cycles=t,segments=s)
    return result


def run(case,n,core,rounds,*,controls=False):
    area=source_area(case,n)
    modes=METHODS[:2] if controls else METHODS
    folders=names(case,n)
    if not controls:
        require(independently_ready(case,n,area,folders),'actual verified stock journal and complete cold packets are required')
    root=OUT/(case+str(n))/('controls-only' if controls else 'cold')
    root.mkdir(parents=True,exist_ok=True)
    aggregate={}
    for role,cohort,name in folders:
        folder=area/name;dest=root/name;dest.mkdir(parents=True,exist_ok=True)
        paths=[folder/k for k in ('dates','req','expected','raw-control')]
        if not controls:paths.append(folder/'wire')
        paths.extend(installed_paths(case).values())
        inventory={str(f):sha256(f.read_bytes()).hexdigest() for f in paths}
        (dest/'inputs.json').write_text(json.dumps(inventory,sort_keys=True,indent=2)+'\n')
        trials=[]
        for i in range(rounds):
            for method in modes[i%len(modes):]+modes[:i%len(modes)]:
                info=measure(case,role,method,folder,core,dest,make_reference=i==0 and method=='literal-wasm')
                trials.append(dict(method=method,round=i,**info))
            (dest/'trials.json').write_text(json.dumps(trials,sort_keys=True,indent=1)+'\n')
        stats={}
        for method in modes:
            rows=[x for x in trials if x['method']==method]
            one=rows[0]
            stats[method]={k:median(v[k] for v in rows) for k in
                           ('verify_ns','cpu_seconds','wire_decode_through_ns','output_inclusive_ns',
                            'output_inclusive_cpu','launch_to_verification_seconds','self_hwm_kib',
                            'largest_completed_child_hwm_kib','sampled_tree_pss_kib','observed_scratch_bytes')}
            stats[method].update(work=one['work'],wire_bytes=one['wire_bytes'],
                wall_range_ns=[min(x['verify_ns'] for x in rows),max(x['verify_ns'] for x in rows)],
                phase_seconds={k:median(row['phases'][k][1] for row in rows)*1e-9 for k in one['phases']})
        require(len({(v['output_sha256'],v['gold_sha256']) for v in trials})==1,'method answer mismatch')
        require(all(sha256(Path(f).read_bytes()).hexdigest()==pin for f,pin in inventory.items()),'input changed within trials')
        item=trials[0]
        cover=dict(original_question_count=item['request_count'],raw_pins=item['raw_pins'],aux_pins=item['auxiliary_pins'],
                   output_references=item['output_refs'],unique_original_positions=item['unique_output_positions'],
                   unique_original_body_bytes=item['unique_output_bytes'],output_sha256=item['output_sha256'],
                   request_sha256=inventory[str(folder/'req')],question_bytes=(folder/'req').stat().st_size,
                   calendar_bytes=(folder/'dates').stat().st_size,methods=stats)
        aggregate[name]=cover
        print(case,n,name,[(m,stats[m]['wire_bytes'],round(stats[m]['verify_ns']*1e-9,3)) for m in modes],flush=True)
    out=dict(case=case,records=n,process_affinity=core,repetitions=rounds,profiles=aggregate,
             source_generation=generation(case,n,area) if not controls else None,
             old_independent_native_pins=([0,16,20,128,144] if case=='go' else [0,8,16,56,128,256,464]),
             later_aux_provenance=('direct original-policy recomputation on genuine signed raw data' if n>464 else None))
    (root/'summary.json').write_text(json.dumps(out,sort_keys=True,indent=2)+'\n')


def audit(sources):
    table={}
    for case,n in sources:
        area=source_area(case,n);folders=names(case,n)
        require(independently_ready(case,n,area,folders),'incomplete cold source artifact')
        dest=OUT/(case+str(n))/'cold'
        result=json.loads((dest/'summary.json').read_bytes())
        result['source_generation']=generation(case,n,area)
        result['public_installation_file_bytes']={str(target):source.stat().st_size
                                                   for target,source in installed_paths(case).items()}
        for role,_,name in folders:
            folder=area/name
            raw,receipt,ipc=audit_received(case,n,area,folder)
            row=result['profiles'][name]
            for method,arm in row['methods'].items():
                w=arm['work']
                require(w['source_rows']==n and w['raw_bytes']==raw and
                        w['supplied_mapper_bytes']+w['masked_bytes']==raw and
                        w['external_signed_size']==(71661705 if case=='go' else 68732793),
                        'mismatched row audit, raw extent or signed checkpoint')
                report=json.loads((area/'packets.json').read_bytes())[name]
                require(arm['wire_bytes']==report['cold_bytes' if method=='gap-gcc' else 'full_bytes'],
                        'published wire length changed')
            for f,pin in json.loads((dest/name/'inputs.json').read_bytes()).items():
                require(sha256(Path(f).read_bytes()).hexdigest()==pin,'served or installed file changed')
            row['actual_received_receipt_sha256']=receipt
            row['mapper_input_abi_bytes']={m:ipc['wasm-'+role] if m=='literal-wasm' else ipc[m] for m in METHODS}
            row['preinstalled_journal_wire_bytes']=json.loads((area/'packets.json').read_bytes())[name]['warm_bytes']
            fully=row['methods']['literal-gcc'];sparse=row['methods']['gap-gcc']
            saved=fully['wire_bytes']-sparse['wire_bytes']
            overhead=sparse['verify_ns']-fully['verify_ns']
            row['matched_native_difference']=dict(incoming_bytes_saved=saved,median_extra_verification_seconds=overhead*1e-9,
                omitted_original_bytes_after_output_patches=sparse['work']['masked_bytes']-sparse['work']['return_patch_bytes'],
                sequential_transfer_break_even_bytes_per_second=saved*1e9/overhead if saved>0 and overhead>0 else None)
        if n>464:
            control=OUT/(case+str(n))/'controls-only'
            for _,_,name in folders:
                require(same(control/name/'ground-truth-bodies',dest/name/'ground-truth-bodies'),
                        'independent calibration got a different actual output')
        table[case+str(n)]=result
    return table


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['run','worker','audit'])
    parser.add_argument('case',nargs='?',choices=['go','sabre'])
    parser.add_argument('n',type=int,nargs='?')
    parser.add_argument('--role',choices=['ordinary','grouped'])
    parser.add_argument('--method',choices=METHODS)
    parser.add_argument('--core',type=int,default=77)
    parser.add_argument('--rounds',type=int,default=3)
    parser.add_argument('--controls-only',action='store_true')
    args=parser.parse_args()
    if args.action=='audit':
        if args.case and not args.n:parser.error('a case-specific audit requires the source length')
        sources=[(args.case,args.n)] if args.case else [('go',144),('sabre',464),('sabre',1024),('sabre',2048)]
        audited=audit(sources)
        output=OUT/(args.case+str(args.n)+'-audit.json' if args.case else 'summary.json')
        output.write_text(json.dumps(audited,sort_keys=True,indent=2)+'\n')
        print(list(audited))
    elif args.action=='worker':
        if args.role is None or args.method is None:parser.error('worker requires role and method')
        child(args.case,args.role,args.method)
    else:
        if args.n is None or args.rounds<1:parser.error('run requires source length and positive rounds')
        run(args.case,args.n,args.core,args.rounds,controls=args.controls_only)
