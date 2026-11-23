"""Re-open the same delivered common bytes without giving the verifier any independent copy of the source corpus."""

import argparse,json,subprocess,sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from check_shared_window_genesis import config
from prefix_moment_archive import ROOT,LIB


def verify(case,n,kind,all_clients,packet_type='public'):
    d=ROOT/(case+str(n))/kind;store,_,_,wasm,reader,notes=config(case);meta=json.loads((d/'checked.json').read_bytes())
    files=[LIB,store/'trust',wasm,reader,notes,store.parent/('final-binary_issuances.id' if kind=='ordinary' else 'final-registered_rows.id'),
           Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host')]
    report={}
    for mode in ('raw','semantic'):
        tests=[]
        for j in range(12) if all_clients else (0,5,11):
            with TemporaryDirectory() as tmp:
                for f in files:
                    path=Path(tmp)/f;path.parent.mkdir(exist_ok=True,parents=True);path.symlink_to(f.resolve())
                paths=[d/'request',d/(mode+'.'+packet_type),d/(str(j)+'.cache')]
                cmd=[sys.executable,Path(__file__).with_name('public_repair_receiver.py').resolve(),case,kind,
                     *(p.resolve() for p in paths),'--calendar',(d/'calendar').resolve(),'--errors',str(meta['radius'] if mode=='semantic' else 0)]
                proc=subprocess.run(cmd,cwd=tmp,check=True,capture_output=True)
                assert proc.stdout==(d/'expected').read_bytes()
                tests.append(dict(cache=j,common=sha256(paths[1].read_bytes()).hexdigest(),answer=sha256(proc.stdout).hexdigest()))
        report[mode]=tests
    name='isolated.json' if packet_type=='public' else 'isolated-'+packet_type+'.json'
    (d/name).write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(case,kind,sum(map(len,report.values())))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('end',type=int);p.add_argument('kind')
    p.add_argument('--all-clients',action='store_true');p.add_argument('--packet-type',choices=('public','qpascal'),default='public')
    a=p.parse_args();verify(a.case,a.end,a.kind,a.all_clients,a.packet_type)
