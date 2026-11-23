"""Benchmark full, independently checked native-history reads in fresh isolated single-core processes."""

import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import resource
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns, sleep

import zstandard
from bench_temporal_native_source import inputs, process_tree_memory
from check_shared_window_genesis import config
import external_prefix_caps as caps
import interleaved_native_source as relay
from packed_digit_runs import require
import shared_window_codec as transport
import shared_window_genesis as original
from shared_window_service import read_questions
import temporal_replay_reader as temporal
from temporal_replay_tape import inflated


ROOT=Path('tmp/interleaved-cold-cost-2026-11-23')
ARCHIVE=Path('tmp/interleaved-native-2026-11-23')
LEGACY=Path('tmp/temporal-native-source-2026-11-22')
FILE=Path(__file__).resolve()
MODES=('original','immediate','deferred','covered64','relay64','box64')


def cpu():
    a=resource.getrusage(resource.RUSAGE_SELF)
    b=resource.getrusage(resource.RUSAGE_CHILDREN)
    return a.ru_utime+a.ru_stime+b.ru_utime+b.ru_stime


def answer_wire(results):
    # Store every distinct (original coordinate, whole body) and every answer in order.
    # The separately encoded official digest list is computed after service timing.
    originals={}
    coordinates=[]
    for answer in results:
        positions=[]
        for p,value in answer:
            require(originals.setdefault(p,value)==value,'different bodies at one original index')
            positions.append(p)
        coordinates.append(positions)
    return caps.encode([[list(v) for v in sorted(originals.items())],coordinates])


def input_payload(raw):
    with raw.open('rb') as f:
        tag=f.read(4)
    if tag[:3]==b'GRB':
        with inflated(raw) as (fmt,stream):
            buf=bytearray(b'GR1'+bytes([fmt]))
            while chunk:=stream.read(65536):
                buf.extend(chunk)
                require(len(buf)<=4+(1<<30),'oversized original input')
            return bytes(buf)
    return raw.read_bytes()


def child(case,role,mode):
    base=Path('input')
    raw=base/'raw'
    name='go' if case=='large' else case
    clock=Path('clock')
    clock.touch()
    rss_before=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    start_cpu=cpu()
    start=perf_counter_ns()
    _,trust,_,wasm,policy,notes=config(name)
    calendar=caps.decode((base/'calendar').read_bytes())
    qs=read_questions(transport.decode((base/'request').read_bytes()))
    if mode=='original':
        results,work=original.read(trust,role,calendar,qs,input_payload(raw),policy,wasm,notes,transport_batch=256)
    elif mode in ('immediate','deferred','covered64','private4'):
        companion=(base/'private','private',4,False) if mode=='private4' else None
        results,work=temporal.read(trust,role,calendar,qs,raw,policy,wasm,notes,
                                  transport_batch=256,conditioned=mode in ('covered64','private4'),
                                  residual_limit=64,remote=companion,
                                  chronological=mode if mode in ('immediate','deferred') else None)
    else:
        require(mode in ('relay64','rect64','box64'),'unknown reader')
        header=caps.decode((base/'header').read_bytes())
        box=mode=='box64'
        if box:
            require(len(header)==3 and header[0]==b'ILoldbox','invalid box catalogue header')
            _,reverse,counts=header
        else:
            require(len(header) in (3,4) and header[0]==b'ILreplay' and header[2]==1+int(role=='grouped'),
                    'invalid legacy relay header')
            counts,reverse=header[1],header[3] if len(header)==4 else False
        with ExitStack() as stack:
            streams=[]
            for i in range(1+int(role=='grouped')+int(box)):
                f=stack.enter_context((base/f'stream-{i}').open('rb'))
                streams.append(stack.enter_context(zstandard.ZstdDecompressor().stream_reader(f,read_across_frames=True)))
            results,work=relay.read(trust,role,calendar,qs,raw,policy,wasm,notes,
                                    streams[1:] if box else streams,counts,64,
                                    box_header=streams[0] if box else None,reverse=reverse)
    verified=perf_counter_ns()
    verified_cpu=cpu()
    peak=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    clock.rename('verified')
    result_tape=answer_wire(results)
    rendered=perf_counter_ns()
    rendered_cpu=cpu()
    # These files are an external independent-test harness, never inputs to the verifier.
    Path('received').write_bytes(result_tape)
    golden=caps.encode([sha256(caps.encode(a)).digest() for a in results])
    Path('digests').write_bytes(golden)
    print(json.dumps(dict(wall_seconds=(verified-start)*1e-9,cpu_seconds=verified_cpu-start_cpu,
        wall_with_output=(rendered-start)*1e-9,cpu_with_output=rendered_cpu-start_cpu,verified_end_ns=verified,
        receiver_hwm_kib=peak,receiver_initial_hwm_kib=rss_before,requests=len(results),
        returned=sum(map(len,results)),actual_result_bytes=len(result_tape),
        actual_digest=sha256(result_tape).hexdigest(),work=work)))


def scratch_size(root,pid):
    # Include named files that have been closed, plus deleted TemporaryFile/SQLite files
    # still open under this trial's private TMPDIR. Deduplicate multiple handles.
    observed={}
    def add(path):
        try:
            st=path.stat()
            if (st.st_mode & 0o170000)==0o100000:
                observed[st.st_dev,st.st_ino]=(st.st_size,st.st_blocks*512)
        except (FileNotFoundError,ProcessLookupError,PermissionError):
            pass
    for f in root.rglob('*'):
        add(f)
    todo=[pid];seen=set()
    while todo:
        p=todo.pop()
        if p in seen:
            continue
        seen.add(p)
        area=Path('/proc')/str(p)
        try:
            for t in (area/'task').glob('*/children'):
                todo.extend(map(int,t.read_text().split()))
            for fd in (area/'fd').iterdir():
                try:
                    if os.readlink(fd).startswith(str(root)+'/'):
                        add(fd)
                except (FileNotFoundError,ProcessLookupError,PermissionError):
                    pass
        except (FileNotFoundError,ProcessLookupError,PermissionError):
            pass
    return sum(v[0] for v in observed.values()),sum(v[1] for v in observed.values())


def assets(case,role):
    cohort='archive' if case=='large' else 'sparse'
    calendar,raw,req,gold=inputs(case,role,cohort)
    where=ARCHIVE/case/role
    assert caps.decode((where/'calendar').read_bytes())==list(calendar)
    assert (where/'request').read_bytes()==req.read_bytes() and (where/'expected').read_bytes()==gold.read_bytes()
    common={'raw':raw,'request':req,'calendar':where/'calendar'}
    variants={m:{} for m in MODES}
    for m,label in [('relay64','64'),('rect64','rect64'),('box64','box64')]:
        variants[m]={'header':where/(label+'.head')}
        for i in range(1+int(role=='grouped')+int(m=='box64')):
            variants[m][f'stream-{i}']=where/(label+f'-{i}.zst')
    previous=LEGACY/(case+'-'+role+'-'+cohort+'-private4.reorder')
    if previous.is_file():
        variants['private4']={'private':previous}
    store,_,_,wasm,reader,go=config('go' if case=='large' else case)
    return common,variants,gold,(store/'trust',wasm,reader,go)


def measure(case,role,mode,core,common,side,gold,trusted,reference):
    with TemporaryDirectory() as temp:
        wd=Path(temp)
        scratch=wd/'scratch'
        scratch.mkdir()
        (wd/'input').mkdir()
        for name,f in {**common,**side}.items():
            (wd/'input'/name).symlink_to(f.resolve())
        for f in trusted:
            dst=wd/f
            dst.parent.mkdir(exist_ok=True,parents=True)
            dst.symlink_to(f.resolve())
        env={**os.environ,'TMPDIR':str(scratch),'PYTHONDONTWRITEBYTECODE':'1',
             'GOMAXPROCS':'1','OPENBLAS_NUM_THREADS':'1','OMP_NUM_THREADS':'1'}
        cmd=['taskset','-c',str(core),sys.executable,FILE,'worker',case,role,'--mode',mode]
        launch=perf_counter_ns()
        with (wd/'worker.out').open('w') as out,(wd/'worker.err').open('w') as err:
            proc=subprocess.Popen(cmd,stdout=out,stderr=err,cwd=wd,env=env)
            pss=disk=allocated=samples=0
            while proc.poll() is None:
                if (wd/'clock').exists():
                    pss=max(pss,process_tree_memory(proc.pid))
                    size,blocks=scratch_size(scratch,proc.pid)
                    disk=max(disk,size);allocated=max(allocated,blocks);samples+=1
                sleep(.03)
        if proc.returncode:
            raise RuntimeError((wd/'worker.err').read_text())
        result=json.loads((wd/'worker.out').read_bytes())
        require((wd/'digests').read_bytes()==gold.read_bytes(),'different independent per-request golden answers')
        if not reference.exists():
            require(mode=='original','first reference must be the independent original reader')
            reference.write_bytes((wd/'received').read_bytes())
        with (wd/'received').open('rb') as observed,reference.open('rb') as expected:
            while True:
                a=observed.read(65536)
                require(a==expected.read(65536),'actual returned bytes or answer positions differ')
                if not a:
                    break
        with common['raw'].open('rb') as f:
            tag=f.read(4)
        n=result['work'].get('source',result['work'].get('raw_count',0))
        design_spool=(8*n if tag[3]%4==2 and mode!='original' else 0)
        result.update(launch_to_verified_seconds=(result.pop('verified_end_ns')-launch)*1e-9,
                      sampled_tree_pss_kib=pss,sampled_scratch_bytes=disk,
                      sampled_scratch_allocated_bytes=allocated,process_samples=samples,
                      source_bytes=common['raw'].stat().st_size,helper_bytes=sum(f.stat().st_size for f in side.values()),
                      request_bytes=common['request'].stat().st_size,calendar_bytes=common['calendar'].stat().st_size,
                      native_length_spool_bytes=design_spool)
        return result


def run(case,role,core,rounds,suite):
    try:
        allowed=os.sched_getaffinity(0)
    except AttributeError:
        raise RuntimeError('requires Linux CPU affinity and /proc')
    require(core in allowed,'unavailable benchmark core')
    common,profiles,gold,trusted=assets(case,role)
    area=ROOT/case/role
    dest=area if suite=='base' else area/'cap64-schedules'
    dest.mkdir(parents=True,exist_ok=True)
    reference=area/'original-answers.bin'
    if suite=='schedules':
        require(reference.is_file(),'first run the original-reader baseline for exact output tape comparison')
        profiles={m:profiles[m] for m in ('relay64','rect64','box64')}
    else:
        del profiles['rect64']
    inventory={str(f):sha256(f.read_bytes()).hexdigest() for f in
               {*common.values(),gold,*trusted,*(f for v in profiles.values() for f in v.values())}}
    (dest/'inputs.json').write_text(json.dumps(inventory,indent=2,sort_keys=True)+'\n')
    values=[]
    modes=list(profiles)
    for r in range(rounds):
        offset=(r*max(1,len(modes)//3))%len(modes)
        for mode in modes[offset:]+modes[:offset]:
            stats=measure(case,role,mode,core,common,profiles[mode],gold,trusted,reference)
            values.append(dict(mode=mode,round=r,**stats))
            tmp=dest/'trials.new'
            tmp.write_text(json.dumps(values,indent=1,sort_keys=True)+'\n')
            tmp.replace(dest/'trials.json')
            print(case,role,r,mode,round(stats['wall_seconds'],3),stats['sampled_tree_pss_kib'],flush=True)
    fields=['wall_seconds','cpu_seconds','wall_with_output','cpu_with_output','launch_to_verified_seconds',
            'receiver_hwm_kib','sampled_tree_pss_kib','sampled_scratch_bytes','sampled_scratch_allocated_bytes']
    report={}
    for mode in modes:
        records=[v for v in values if v['mode']==mode]
        out={field:median(row[field] for row in records) for field in fields}
        out.update(wall_range=[min(row['wall_seconds'] for row in records),max(row['wall_seconds'] for row in records)],
                   helper_bytes=records[0]['helper_bytes'],source_bytes=records[0]['source_bytes'],
                   design_length_spool_bytes=records[0]['native_length_spool_bytes'],
                   work=records[0]['work'])
        report[mode]=out
    one=values[0]
    answer=dict(case=case,role=role,core=core,trials_per_mode=rounds,request_bytes=one['request_bytes'],
                calendar_bytes=one['calendar_bytes'],requests=one['requests'],returned=one['returned'],
                actual_result_bytes=one['actual_result_bytes'],verified_raw_output_sha256=one['actual_digest'],
                settings=dict(temporary_residual_limit=64,relay_slot_limit=64,private_lanes=4,process_sample_ms=30),
                modes=report)
    (dest/'summary.json').write_text(json.dumps(answer,indent=2,sort_keys=True)+'\n')


def aggregate():
    joined={}
    for case,role in [('go','ordinary'),('go','grouped'),('sabre','ordinary'),('sabre','grouped'),('large','ordinary')]:
        area=ROOT/case/role
        report=json.loads((area/'summary.json').read_bytes())
        follow=json.loads((area/'cap64-schedules/summary.json').read_bytes())
        require(report['verified_raw_output_sha256']==follow['verified_raw_output_sha256'] and
                report['actual_result_bytes']==follow['actual_result_bytes'],'different cross-suite raw outputs')
        inputs=json.loads((area/'inputs.json').read_bytes())
        paired=json.loads((area/'cap64-schedules/inputs.json').read_bytes())
        require(all(inputs[f]==paired[f] for f in inputs.keys()&paired.keys()),'benchmark inputs changed across suites')
        for f,pin in (inputs|paired).items():
            require(sha256(Path(f).read_bytes()).hexdigest()==pin,'benchmarked input differs from recorded file')
        report['cap64_matched_supplement']=follow['modes']
        book=json.loads((ARCHIVE/case/role/'catalogue.json').read_bytes())
        require(book['bytes']==(ARCHIVE/case/role/'geometry.archive').stat().st_size,'different archived catalogue')
        report['server_catalogue_bytes']=book['bytes']
        report['physical_catalogue_highest_ready_prefix']=book['ready']
        report['provenance']=('Original signed Go raw history; original BI pins beyond 128 computed at the declared calendar.'
                              if case=='large' else 'Original signed application and genuine independently held historical BI/BG2 pins.')
        joined[case+'-'+role]=report
    summary=dict(cases=joined,measurement=dict(
        session='Fresh single-core isolated receiver processes sharing the host filesystem page cache.',
        verifier='From reading approved configuration, calendar, compressed request and raw/side packets through returning the actual source-checked answers.',
        cpu='Sum of receiver user/system CPU and its reaped child processes. Process creation and Python module import precede the internal timer.',
        memory='Verifier self RSS high-water mark and concurrent process-tree PSS sampled every 30 ms are distinct measurements.',
        scratch='Sampled private TMPDIR and unlinked open files, plus native-reported final SQLite and raw-length table counts. Samples can miss short-lived files.',
        audit='Each received answer was compared with its independent per-question golden and each canonical raw-body/coordinate tape to the original reader.',
        relay='Capacity 64 bounds each relay stage individually. Output bodies and request state, WASM, interpreter, parsing, native hash state and two BG2 stages are separate.',
        bounds='Relay advice is fixed before the fresh private multiset challenge. Original signature and approved policy assumptions also apply.'))
    (ROOT/'summary.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n')


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('action',choices=['run','worker','aggregate'])
    cli.add_argument('case',nargs='?',choices=['go','sabre','large'])
    cli.add_argument('role',nargs='?',choices=['ordinary','grouped'])
    cli.add_argument('--mode',choices=[*MODES,'private4','rect64'])
    cli.add_argument('--suite',choices=['base','schedules'],default='base')
    cli.add_argument('--core',type=int,default=78)
    cli.add_argument('--rounds',type=int,default=3)
    args=cli.parse_args()
    require(args.rounds>0,'positive trial count required')
    if args.action!='aggregate' and (args.case is None or args.role is None):
        cli.error('run and worker require a source and an issuer role')
    if args.action=='worker' and args.mode is None:
        cli.error('worker requires a verifier mode')
    if args.action=='aggregate':
        aggregate()
    elif args.action=='worker':
        child(args.case,args.role,args.mode)
    else:
        run(args.case,args.role,args.core,args.rounds,args.suite)
