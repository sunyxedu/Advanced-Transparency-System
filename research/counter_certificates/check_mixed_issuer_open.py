"""Match the tested mixed response, prior omission and literal alternatives under each genuine native issuer."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_causal_cochange_origin import public
from check_extended_source_queries import native,cold
from check_lifetime_fused_source import current
from check_mixed_ranked_frames import AREA,mixed_questions
from check_shared_window_service import wanted
from detached_graph_read import Trust,signed_link
import external_prefix_caps as caps
import licensed_projection_receiver as prior
import licensed_record_projection as licensed
import mixed_issuer_open as issuer_read
from mixed_ranked_frames import Publisher
from multihead_repair_receiver import best_transport,transport
import origin_conditioned_genesis as full
from packed_digit_runs import require
from shared_window_genesis import record_tape


def detached():
    audited={}
    script=Path(__file__).resolve()
    for target in sorted(AREA.glob('*/*/matched-issuers.json')):
        a=json.loads(target.read_bytes())
        scope=json.loads((target.parent/'partial.json').read_bytes())
        s,_,_=current(scope['case'],scope['n'])
        graph,_,wasm,driver,notes=public(scope['case'])
        E=len(s.views['ordinary'])-1
        qs=mixed_questions(s,{E} if scope['cohort']=='late' else {i for i in range(1,E+1) if i%2==0})
        for role in ('ordinary','grouped'):
            sizes=a['profiles'][role]['bytes']
            best=min((k for k in sizes if k.startswith('partial-')),key=sizes.get)
            request=qs if role=='ordinary' else [[*q[:-1],s.views[role][q[0]].root] for q in qs]
            packet=target.parent/(role+'-'+best+'.cold')
            with TemporaryDirectory() as td:
                d=Path(td)
                for key,content in [('trust',(graph/'trust').read_bytes()),('image',s.images[role].encode()),
                                    ('packet',packet.read_bytes()),('request',caps.encode(request))]:
                    (d/key).write_bytes(content)
                for name,path in [('host',s.host),('notes',notes),('driver',driver),('wasm',wasm)]:
                    (d/name).symlink_to(path.resolve())
                command=[sys.executable,script,'child',role]
                output=subprocess.run(command,cwd=d,capture_output=True)
                require(output.returncode==0 and output.stdout.decode().strip()==a['gold'],output.stderr.decode(errors='replace'))
                wrong=[list(q) for q in request]
                wrong[-1][7]=bytes(32)
                (d/'request').write_bytes(caps.encode(wrong))
                denied=subprocess.run(command,cwd=d,capture_output=True)
                require(denied.returncode!=0,'detached original issuer accepted a different auxiliary pin')
                audited[str(packet.relative_to(AREA))]=sizes[best]
    require(len(audited)==8,'missing independent issuer comparisons')
    (AREA/'detached-issuers.json').write_text(json.dumps(audited,indent=2)+'\n')
    print(audited,flush=True)


def check(case,n,cohort):
    s,_,signed=current(case,n)
    folder=AREA/(case+str(n))/cohort
    initial=json.loads((folder/'verified.json').read_bytes())
    partial=json.loads((folder/'partial.json').read_bytes())
    E=len(initial['calendar'])
    ordinary=mixed_questions(s,{E} if cohort=='late' else {i for i in range(1,E+1) if i%2==0})
    t=tuple(wanted(s,ordinary))
    require(sha256(caps.encode(t)).hexdigest()==initial['gold']==partial['gold'],'cross-issuer requests changed')
    results={}
    zero,_=Publisher(s,ordinary).body(set())
    for role in ('ordinary','grouped'):
        q=ordinary if role=='ordinary' else [[*req[:-1],s.views[role][req[0]].root] for req in ordinary]
        cert=s.receipts[role].read_bytes()
        candidates={}
        for tag in partial['candidates']:
            old=transport((folder/(tag+'.cold')).read_bytes())
            candidates['partial-'+tag]=[b'MRissued',cert,signed,old[3]]
        for group in ('joint','previous-global','previous-separate'):
            name=min((k for k in initial['candidates'] if k.split('/')[0]==group),key=lambda k:initial['candidates'][k]['bytes'])
            base=transport((folder/(name.replace('/','-')+'.cold')).read_bytes())
            if group=='joint':
                candidates[name]=[b'MRissued',cert,signed,base[3]]
            else:
                candidates[name]=[b'LPframes' if group=='previous-separate' else b'LPbatch1',role,cert,base[3],base[4]]
        ranked=transport((folder/'all-ranked.cold').read_bytes())
        if role=='ordinary':
            candidates['all-ranked']=[b'MRissued',cert,signed,ranked[3]]
        candidates['all-ranked-mixed']=[b'MRissued',cert,signed,zero]
        candidates['native']=native(s,role,q)
        for i in range(3):
            candidates['raw'+str(i)]=[b'MRwhole1',cert,signed,[initial['calendar'],i,record_tape(s.raw[:n],i)]]
        sizes={}
        for name,candidate in candidates.items():
            buf,codec=best_transport(candidate)
            v=transport(buf)
            if v[0]==b'MRissued':
                got,_=issuer_read.read(role,s.trust,s.images[role],s.host,s.notes,q,buf,(s.reader,s.wasm))
            elif v[0]==b'MRwhole1':
                j=prior.get_journal(case,role,role,v[1])
                _,term=licensed.issued_endpoint(role,s.trust,j)
                snap=signed_link(s.trust.origin,v[2],term,s.notes)
                got=full.read(role,s.trust,j,(term.size,term.raw,*snap),q,v[3],s.reader,s.wasm)
            elif name=='native':
                got=cold(s,role,q,v)
            else:
                got=prior.read_decoded(case,role,q,v)
            require(tuple(got)==t,'original issuer base or returned records changed')
            sizes[name]=len(buf)
            if name.startswith('partial-'):
                (folder/(role+'-'+name+'.cold')).write_bytes(buf)
        results[role]=dict(receipt_sha256=sha256(cert).hexdigest(),bytes=sizes)
    path=folder/'matched-issuers.json'
    path.write_text(json.dumps(dict(gold=initial['gold'],profiles=results),indent=2)+'\n')
    print(case,n,cohort,[(r,sorted((v,k) for k,v in x['bytes'].items())[:5]) for r,x in results.items()],flush=True)


if __name__=='__main__':
    if sys.argv[1]=='child':
        h=lambda name:Path(name).read_bytes()
        q=caps.decode(h('request'))
        result,_=issuer_read.read(sys.argv[2],Trust(*caps.decode(h('trust'))),h('image').decode(),
                                 Path('host').resolve(),Path('notes').resolve(),q,h('packet'),
                                 (Path('driver').resolve(),Path('wasm').resolve()))
        print(sha256(caps.encode(result)).hexdigest())
        sys.exit()
    if sys.argv[1]=='detached':
        detached()
        sys.exit()
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case');p.add_argument('n',type=int);p.add_argument('cohort')
    a=p.parse_args()
    check(a.case,a.n,a.cohort)
