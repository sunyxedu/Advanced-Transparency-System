"""Run matched fresh-process chronological and transposed receivers against identical signed raw packets."""

import argparse,json,resource,subprocess,sys
from hashlib import sha256
from pathlib import Path
from time import perf_counter,process_time,sleep
from tempfile import TemporaryFile

from check_shared_window_genesis import config
import external_prefix_caps as caps
import shared_window_codec as codec
from shared_window_service import read_questions,pack_questions
import shared_window_genesis as original
from temporal_replay_reader import read
from temporal_replay_tape import inflated


ROOT=Path('tmp/temporal-native-source-2026-11-22')


def prepare_large():
    from base64 import b64decode
    from collections import defaultdict
    from scaled_go_direct_source import CALENDAR,CORPUS
    from check_scaled_go_trace import State
    root=Path('tmp/go-scaled-direct-2026-11-22')
    views=[State.decode(v) for v in caps.decode((root/'views.cbor').read_bytes())]
    final=views[-1];rows=[b64decode(v,validate=True) for v in json.loads(CORPUS.read_bytes())['Texts']]
    names=caps.decode((root/'native-labels.cbor').read_bytes());data=defaultdict(list)
    for i,group in enumerate(names):
        for k in set(group):data[k].append((i,rows[i]))
    q=[[len(CALENDAR),final.size,final.raw,k,0,final.size,False,final.mapping] for k in sorted(data)]
    gold=[sha256(caps.encode(data[v[3]])).digest() for v in q]
    allq=[];allg=[]
    for name in ('certified-128-dense','previous-210','mixed-256','tip-single'):
        allq.extend(read_questions(codec.decode((root/name/'request').read_bytes())))
        allg.extend(caps.decode((root/name/'golden').read_bytes()))
    for prefix,queries,g in [('archive',allq,allg),('fullkeys',q,gold)]:
        (ROOT/(prefix+'.req')).write_bytes(codec.encode(pack_questions(queries))[0]);(ROOT/(prefix+'.gold')).write_bytes(caps.encode(g))
    pins=[[i,v.size,v.raw,b'absent-fold-probe',0,0,False,v.mapping] for i,v in enumerate(views)]
    (ROOT/'allpins.req').write_bytes(codec.encode(pack_questions(q+pins))[0])
    (ROOT/'allpins.gold').write_bytes(caps.encode(gold+[sha256(caps.encode([])).digest()]*len(pins)))

def prepare_large_grouped():
    from base64 import b64decode
    from scaled_go_direct_source import CALENDAR,CORPUS
    from check_shared_native_histories import obtain
    from shared_window_genesis import GroupIndex
    from checkpoint_manifest import from_leaves
    from ct_cold_disclosure import TreeHash
    root=Path('tmp/go-scaled-direct-2026-11-22')
    prior=obtain('go',128);policy=prior.trust
    raw=json.loads(CORPUS.read_bytes())['Texts']
    labels=caps.decode((root/'native-labels.cbor').read_bytes())
    index=GroupIndex(policy.rules());roots=[index.root];base=0
    for size in CALENDAR:
        leaves=[TreeHash.leaf(b64decode(v,validate=True)) for v in raw[base:size]]
        _,pairs=from_leaves(policy.policy,base,leaves,labels[base:size])
        index.append(pairs);roots.append(index.root);base=size
    assert roots[:len(prior.views['grouped'])]==[v.root for v in prior.views['grouped']]
    (ROOT/'large-reconstructed-bg2-roots').write_bytes(caps.encode(roots))
    for cohort in ('fullkeys','allpins','archive','tip-single','previous-210','mixed-256'):
        path=ROOT/(cohort+'.req') if cohort in ('fullkeys','allpins','archive') else root/cohort/'request'
        q=read_questions(codec.decode(path.read_bytes()))
        mapped=[[*v[:-1],roots[v[0]]] for v in q]
        (ROOT/('grouped-'+cohort+'.req')).write_bytes(codec.encode(pack_questions(mapped))[0])


def prepare_small(case):
    from check_shared_native_histories import obtain
    from check_extended_source_queries import questions
    from check_shared_window_service import wanted
    n=144 if case=='go' else 464
    s=obtain(case,n)
    path=Path('tmp/shared-successor-facts-2026-11-22')/(case+str(n))/'mixed-ordinary'
    full=read_questions(codec.decode((path/'all-request').read_bytes()))
    digest=(path/'all-answers').read_bytes()
    for kind in ('ordinary','grouped'):
        for cohort in ('all','sparse','popular'):
            if cohort=='all':
                q=full if kind=='ordinary' else [[*v[:-1],s.views['grouped'][v[0]].root] for v in full]
                gold=digest
            else:
                q=questions(s,kind,cohort=='popular')
                gold=caps.encode([sha256(caps.encode(v)).digest() for v in wanted(s,q)])
            f=ROOT/(case+'-'+kind+'-'+cohort)
            f.with_suffix('.req').write_bytes(codec.encode(pack_questions(q))[0]);f.with_suffix('.gold').write_bytes(gold)


def inputs(case,role,cohort):
    if case=='large':
        from scaled_go_direct_source import CALENDAR
        home=Path('tmp/go-scaled-direct-2026-11-22')
        qf,gf=(ROOT/(cohort+'.req'),ROOT/(cohort+'.gold')) if cohort in ('allpins','archive','fullkeys') else (home/cohort/'request',home/cohort/'golden')
        if role=='grouped':qf=ROOT/('grouped-'+cohort+'.req')
        return CALENDAR,home/'installed.wire',qf,gf
    n=144 if case=='go' else 464
    home=Path('tmp/shared-successor-facts-2026-11-22')/(case+str(n))
    area=home/'full-original-controls'
    calendar=json.loads((area/'checked.json').read_bytes())['original_calendar']
    base=ROOT/(case+'-'+role+'-'+cohort)
    return calendar,area/'original-genesis.br11',base.with_suffix('.req'),base.with_suffix('.gold')


def worker(a):
    calendar,path,req,gold=inputs(a.case,a.role,a.cohort)
    _,trust,_,wasm,reader,go=config('go' if a.case=='large' else a.case)
    q=read_questions(codec.decode(req.read_bytes()))
    if not gold.exists():raise ValueError('missing independent expected answers')
    start_rss=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    start=perf_counter();cpu=process_time()
    old_child=resource.getrusage(resource.RUSAGE_CHILDREN)
    if a.mode=='original':
        wire=path.read_bytes()
        if wire[:3]==b'GRB':
            with inflated(path) as (layout,stream):
                blocks=[b'GR1'+bytes([layout])];size=0
                while value:=stream.read(65536):
                    size+=len(value)
                    if size>1<<30:raise ValueError('oversized original replay')
                    blocks.append(value)
                wire=b''.join(blocks)
                del blocks
        result,cost=original.read(trust,a.role,calendar,q,wire,reader,wasm,go,transport_batch=256)
    else:
        ext=a.mode in ('sha','private','cached','lattice','budget')
        sidecar=ROOT/(a.case+'-'+a.role+'-'+a.cohort+'-'+a.mode+str(a.lanes)+(('-s'+str(a.limit)) if a.mode=='budget' else '')+('-twice' if a.reference_matrix else '')+'.reorder')
        result,cost=read(trust,a.role,calendar,q,path,reader,wasm,go,conditioned=a.mode=='covered' or ext,residual_limit=a.limit,
                         remote=(sidecar,a.mode,a.lanes,a.build_advice) if ext else None,name_major=not a.reference_matrix,
                         chronological=a.mode if a.mode in ('immediate','deferred') else None)
    elapsed=perf_counter()-start
    peak=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    end_child=resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu=process_time()-cpu+(end_child.ru_utime-old_child.ru_utime)+(end_child.ru_stime-old_child.ru_stime)
    assert [sha256(caps.encode(v)).digest() for v in result]==caps.decode(gold.read_bytes())
    return dict(wall_seconds=elapsed,process_tree_cpu_seconds=cpu,receiver_peak_kib=peak,receiver_initial_peak_kib=start_rss,answers=len(result),
                returned=sum(map(len,result)),input_bytes=path.stat().st_size+cost.get('advice_bytes',0),cost=cost)


def process_tree_memory(pid):
    todo=[pid];total=0;visited=set()
    while todo:
        p=todo.pop()
        if p in visited:continue
        visited.add(p)
        directory=Path('/proc')/str(p)
        try:
            for text in (directory/'smaps_rollup').read_text().splitlines():
                if text.startswith('Pss:'):
                    total+=int(text.split()[1]);break
            for f in (directory/'task').glob('*/children'):
                todo.extend(map(int,f.read_text().split()))
        except (FileNotFoundError,ProcessLookupError,PermissionError):
            continue
    return total


def measured(command):
    peak=0;samples=0
    with TemporaryFile() as stdout,TemporaryFile() as stderr:
        with subprocess.Popen(command,stdout=stdout,stderr=stderr) as p:
            while p.poll() is None:
                peak=max(peak,process_tree_memory(p.pid));samples+=1;sleep(.05)
        stderr.seek(0)
        if p.returncode:raise RuntimeError(stderr.read().decode())
        stdout.seek(0);result=json.load(stdout)
    result.update(measured_tree_pss_peak_kib=peak,pss_samples=samples)
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('prepare','run','measure'))
    p.add_argument('case',choices=('go','sabre','large'));p.add_argument('role',nargs='?',default='ordinary')
    p.add_argument('cohort',nargs='?',default='archive');p.add_argument('--mode',default='covered')
    p.add_argument('--limit',type=int,default=4096);p.add_argument('--repeat',type=int,default=3)
    p.add_argument('--lanes',type=int,default=16);p.add_argument('--build-advice',action='store_true')
    p.add_argument('--reference-matrix',action='store_true');p.add_argument('--series',default='')
    p.add_argument('--modes',default='original,immediate,deferred,spool,covered')
    a=p.parse_args();ROOT.mkdir(parents=True,exist_ok=True)
    if a.action=='prepare':
        if a.case=='large' and a.role=='grouped':prepare_large_grouped()
        elif a.case=='large':prepare_large()
        else:prepare_small(a.case)
    elif a.action=='run':print(json.dumps(worker(a)))
    else:
        out=ROOT/(a.case+'-'+a.role+'-'+a.cohort+(('-'+a.series) if a.series else '')+'-timings.json');summary=[]
        modes=a.modes.split(',')
        for i in range(a.repeat):
            for mode in modes[i:]+modes[:i]:
                value=measured([sys.executable,__file__,'run',a.case,a.role,a.cohort,'--mode',mode,'--limit',str(a.limit),
                                '--lanes',str(a.lanes)]+(['--reference-matrix'] if a.reference_matrix else []))
                summary.append(dict(mode=mode,**value))
                out.write_text(json.dumps(summary,indent=1,sort_keys=True)+'\n')
                print(mode,value['wall_seconds'],value['receiver_peak_kib'],flush=True)
