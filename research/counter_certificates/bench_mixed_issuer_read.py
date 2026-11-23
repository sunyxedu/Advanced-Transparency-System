"""Time identical cold raw-input, typed-source and returned-answer checks on fresh pinned processes."""

from hashlib import sha256
import json
import os
from pathlib import Path
from resource import getrusage,RUSAGE_CHILDREN,RUSAGE_SELF
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

from check_causal_cochange_origin import public
from check_extended_source_queries import native
from check_lifetime_fused_source import current
from check_mixed_ranked_frames import AREA,mixed_questions
from ct_semantic_index import verified_journal
from detached_graph_read import Trust
import external_prefix_caps as caps
import licensed_record_projection as previous
import mixed_issuer_open as mixed
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require
import rank_batch_service as binary
from shared_window_service import original_source,verify


def cpu():
    a,b=getrusage(RUSAGE_SELF),getrusage(RUSAGE_CHILDREN)
    return a.ru_utime+a.ru_stime+b.ru_utime+b.ru_stime


def child(name,role,core):
    os.sched_setaffinity(0,{core})
    get=lambda name:Path(name).read_bytes()
    trust=Trust(*caps.decode(get('trust')))
    image=get('image').decode()
    host,notes=Path('host').resolve(),Path('notes').resolve()
    driver,wasm=Path('driver').resolve(),Path('wasm').resolve()
    before,wall=cpu(),perf_counter()
    req=caps.decode(get('q'))
    wire=get(name)
    if name=='mixed':
        answers,_=mixed.read(role,trust,image,host,notes,req,wire,(driver,wasm))
    elif name=='native':
        _,cert,signed,body=transport(wire)
        state=original_source(role,trust,image,host,notes,caps.encode([cert,signed]))
        answers=binary.read(state,req,body)[0] if role=='ordinary' else verify(role,state,req,body)
    else:
        tag,kind,cert,signal,body=transport(wire)
        require(tag==b'LPbatch1' and kind==role,'different previous native source profile')
        with TemporaryDirectory() as td:
            receipt=Path(td)/'receipt'
            receipt.write_bytes(cert)
            journal=verified_journal(host,image,receipt)
        answers=previous.read(role,trust,role,journal,signal,req,body,driver,wasm,notes)[0]
    digest=sha256(caps.encode(answers)).hexdigest()
    wall=perf_counter()-wall
    used=cpu()-before
    peak=max(getrusage(RUSAGE_SELF).ru_maxrss,getrusage(RUSAGE_CHILDREN).ru_maxrss)
    print(json.dumps(dict(wall=wall,cpu=used,max_process_rss_KiB=peak,sha256=digest)))


def bench(case,n,cohort,core,*,explicit=False):
    root=AREA/(case+str(n))/cohort
    market=json.loads((root/'matched-issuers.json').read_bytes())
    s,_,signed=current(case,n)
    E=len(s.views['ordinary'])-1
    qs=mixed_questions(s,{E} if cohort=='late' else {i for i in range(1,E+1) if i%2==0})
    graph,_,wasm,driver,notes=public(case)
    script=Path(__file__).resolve()
    output={}
    for role in ('ordinary','grouped'):
        q=qs if role=='ordinary' else [[*v[:-1],s.views[role][v[0]].root] for v in qs]
        prices=market['profiles'][role]['bytes']
        min_for=lambda family:min((k for k in prices if k.startswith(family)),key=prices.get)
        fresh=min_for('partial-')
        older=min_for('previous-global/')
        legacy=transport((root/(older.replace('/','-')+'.cold')).read_bytes())
        lp=best_transport([b'LPbatch1',role,s.receipts[role].read_bytes(),legacy[3],legacy[4]])[0]
        direct=best_transport(native(s,role,q))[0]
        require(len(lp)==prices[older] and len(direct)==prices['native'],'changed matched controls')
        mixed_packet=(root/(role+'-'+fresh+'.cold')).read_bytes()
        if explicit:
            mixed_packet=(root/(role+'-explicit-mixed.cold')).read_bytes()
            lp=(root/(role+'-explicit-previous.cold')).read_bytes()
        with TemporaryDirectory() as td:
            path=Path(td)
            for k,v in [('trust',(graph/'trust').read_bytes()),('image',s.images[role].encode()),('q',caps.encode(q)),
                        ('mixed',mixed_packet),('native',direct),('previous',lp)]:
                (path/k).write_bytes(v)
            for k,v in [('host',s.host),('notes',notes),('driver',driver),('wasm',wasm)]:
                (path/k).symlink_to(v.resolve())
            methods=['mixed','native','previous']
            trials={name:[] for name in methods}
            for i in range(3):
                for name in methods[i:]+methods[:i]:
                    child=subprocess.run([sys.executable,script,'child',name,role,str(core)],cwd=path,capture_output=True)
                    require(child.returncode==0,child.stderr.decode(errors='replace'))
                    got=json.loads(child.stdout)
                    require(got['sha256']==market['gold'],'timed output differs from real original answers')
                    trials[name].append(got)
            output[role]={k:dict(cpu=median(x['cpu'] for x in t),wall=median(x['wall'] for x in t),trials=t) for k,t in trials.items()}
            print(case,n,cohort,role,[(k,round(v['cpu'],3),round(v['wall'],3)) for k,v in output[role].items()],flush=True)
    dest='explicit-timing.json' if explicit else 'fresh-timing.json'
    (root/dest).write_text(json.dumps(dict(core=core,profiles=output),indent=2)+'\n')


if __name__=='__main__':
    if sys.argv[1]=='child':
        child(sys.argv[2],sys.argv[3],int(sys.argv[4]))
    else:
        bench(sys.argv[1],int(sys.argv[2]),sys.argv[3],int(sys.argv[4]),explicit='--explicit' in sys.argv[5:])
