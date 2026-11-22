"""Run matched fresh-process chronological and transposed receivers against identical signed raw packets."""

import argparse,json,resource,subprocess,sys
from hashlib import sha256
from pathlib import Path
from time import perf_counter

from check_extension_crossover import brotli_bytes
from check_shared_window_genesis import config
import external_prefix_caps as caps
import shared_window_codec as codec
from shared_window_service import read_questions,pack_questions
import shared_window_genesis as original
from temporal_replay_reader import read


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
    start=perf_counter()
    if a.mode=='original':
        wire=path.read_bytes()
        if wire[:3]==b'GRB':wire=b'GR1'+wire[3:4]+brotli_bytes(wire[4:],compress=False)
        result,cost=original.read(trust,a.role,calendar,q,wire,reader,wasm,go,transport_batch=256)
    else:
        ext=a.mode in ('sha','private')
        sidecar=ROOT/(a.case+'-'+a.role+'-'+a.cohort+'-'+a.mode+str(a.lanes)+'.reorder')
        result,cost=read(trust,a.role,calendar,q,path,reader,wasm,go,conditioned=a.mode=='covered' or ext,residual_limit=a.limit,
                         remote=(sidecar,a.mode,a.lanes,a.build_advice) if ext else None,
                         chronological=a.mode if a.mode in ('immediate','deferred') else None)
    elapsed=perf_counter()-start
    peak=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    assert [sha256(caps.encode(v)).digest() for v in result]==caps.decode(gold.read_bytes())
    return dict(wall_seconds=elapsed,receiver_peak_kib=peak,receiver_initial_peak_kib=start_rss,answers=len(result),
                returned=sum(map(len,result)),input_bytes=path.stat().st_size+cost.get('advice_bytes',0),cost=cost)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('prepare','run','measure'))
    p.add_argument('case',choices=('go','sabre','large'));p.add_argument('role',nargs='?',default='ordinary')
    p.add_argument('cohort',nargs='?',default='archive');p.add_argument('--mode',default='covered')
    p.add_argument('--limit',type=int,default=4096);p.add_argument('--repeat',type=int,default=3)
    p.add_argument('--lanes',type=int,default=16);p.add_argument('--build-advice',action='store_true')
    a=p.parse_args();ROOT.mkdir(parents=True,exist_ok=True)
    if a.action=='prepare':prepare_large() if a.case=='large' else prepare_small(a.case)
    elif a.action=='run':print(json.dumps(worker(a)))
    else:
        out=ROOT/(a.case+'-'+a.role+'-'+a.cohort+'-timings.json');summary=[]
        modes=['original','immediate','deferred','spool','covered']
        for i in range(a.repeat):
            for mode in modes[i:]+modes[:i]:
                value=json.loads(subprocess.check_output([sys.executable,__file__,'run',a.case,a.role,a.cohort,
                                 '--mode',mode,'--limit',str(a.limit)]))
                summary.append(dict(mode=mode,**value))
                out.write_text(json.dumps(summary,indent=1,sort_keys=True)+'\n')
                print(mode,value['wall_seconds'],value['receiver_peak_kib'],flush=True)
