"""Build and independently replay eight original-map transitions from the signed public Go history."""

from base64 import b64decode,b64encode
from bisect import bisect_left,bisect_right
from collections import defaultdict
import json
from pathlib import Path
from subprocess import run
import sys
from tempfile import TemporaryDirectory
from time import process_time,perf_counter

import zstandard

from check_ct_certified_service import policy
from check_shared_window_genesis import config
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode,decode
from length_hidden_append import make
from native_index_transition import group,transition
from packed_digit_runs import require
from posting_append_controls import count_proof,position_proofs
from rank_page_cover import Directory
from vindex_batch_map import prove
from vindex_cold_windows import authenticate_raw
from vindex_external_audit import EMPTY,ExternalAudit
from vindex_history import leaf
from vindex_signed_extension import AREA,CUTS,positions,signed_corpus


DEST=AREA/'whole-native-transitions'
KEY='!!unregistered:numeric-window!!'
PREFIX='all-multi-'
KINDS=('count','gap','ef','control','shape','mix')
CODEC=zstandard.ZstdCompressor(level=3)


def generate():
    DEST.mkdir(exist_ok=True)
    rows,raw,signed,path,_=signed_corpus()
    postings=positions(rows,raw)
    frames=json.loads((AREA/(PREFIX+'responses.json')).read_bytes())
    witnesses=[defaultdict(list) for _ in CUTS]
    changes=[[] for _ in CUTS]
    for name,ps in sorted(postings.items()):
        tree=Directory(TreeHash,True)
        for p in ps:
            tree.append_leaf(leaf(p))
        previous=0
        for j,t in enumerate(CUTS):
            s=CUTS[j-1] if j else 0
            until=bisect_left(ps,t)
            if previous==until:
                continue
            cut=tree.at(previous)
            changes[j].append((name,cut.root if previous else None,tree.at(until).root))
            if previous:
                shape=make(cut,ps,until-previous)
                count=count_proof(cut,ps)
                gap,ef=position_proofs(cut,ps,0,s)
                control=min((count,gap,ef),key=len)
                options=(count,gap,ef,control,shape,min((control,shape),key=len))
            else:
                options=(b'',)*len(KINDS)
            for kind,proof in zip(KINDS,options,strict=True):
                witnesses[j][kind].append(proof)
            previous=until
    header=encode([signed,list(path)])
    (DEST/'original-source').write_bytes(header)
    costs=[]
    with TemporaryDirectory(dir=DEST) as tmp:
        db=ExternalAudit(tmp)
        try:
            db.build(((k,bisect_right(CUTS,p)+1,p) for k in sorted(postings) for p in postings[k]),len(CUTS))
            for j,t in enumerate(CUTS):
                s=CUTS[j-1] if j else 0
                frame=frames[j]
                require(frame['Raw']==raw.at(t).root.hex() and frame['Map']==db.root(j+1)[1].hex(),'producer archive mismatch')
                receipt=b64decode(frame['Windows'][KEY]['Keys'],validate=True)
                cut=prove(db,j,changes[j])
                common=[receipt,rows[s:t]]
                scope=encode(common)
                (DEST/f'raw-{j}').write_bytes(scope)
                sizes={}
                for kind in KINDS:
                    aux=encode([cut,witnesses[j][kind]])
                    (DEST/f'{kind}-{j}').write_bytes(aux)
                    sizes[kind]=dict(aux=len(aux),split_zstd=len(CODEC.compress(scope))+len(CODEC.compress(aux)),
                                     joint_zstd=len(CODEC.compress(encode([common,aux]))))
                costs.append(dict(raw_from=s,raw_to=t,records=t-s,keys=len(changes[j]),cut_bytes=len(cut),native_receipt=len(receipt),
                                  raw_and_receipt=len(scope),raw_and_receipt_zstd=len(CODEC.compress(scope)),sizes=sizes))
        finally:
            db.close()
    (DEST/'charges.json').write_text(json.dumps(dict(common_external_bytes=len(header),epochs=costs),indent=2)+'\n')


def scopes(points,pins):
    """Unmodified Go client validates the original output signature and embedded state proof at each cut."""
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/'expected-scope.json'
        path.write_text(json.dumps(pins))
        result=run([(AREA/'offline-native').resolve(),(AREA/(PREFIX+'operator.pub')).resolve(),path],
                   input=json.dumps(points).encode(),capture_output=True,check=True,cwd=tmp)
        require(json.loads(result.stdout)==[len(pins),0,0],'wrong number of signed releases verified')


def read(schedule):
    require(len(schedule)==len(CUTS) and all(k in KINDS for k in schedule),'unexpected transition schedule')
    _,trust,_,wasm,vm,go=config('go')
    raw=Directory(TreeHash,False)
    outputs=Directory(TreeHash,False)
    root=EMPTY
    points=[]
    pins=[]
    total_keys=0
    stages=[]
    with policy(vm,wasm,trust.policy) as mapper:
        for j,(t,kind) in enumerate(zip(CUTS,schedule,strict=True)):
            s=raw.count
            receipt,rows=decode((DEST/f'raw-{j}').read_bytes())
            require(len(rows)==t-s,'missing original records')
            for row in rows:
                raw.append_leaf(TreeHash.leaf(row))
            events=defaultdict(list)
            for i in range(0,len(rows),128):
                batch=rows[i:i+128]
                mapped=mapper(batch)
                require(len(mapped)==len(batch),'missing approved raw row')
                for name,ps in group(s+i,mapped).items():
                    events[name].extend(ps)
            cut,proofs=decode((DEST/f'{kind}-{j}').read_bytes())
            cpu=process_time()
            root=transition(root,0,s,t,events,proofs,cut)
            stages.append(dict(cpu=process_time()-cpu,touched=len(events),events=sum(map(len,events.values()))))
            total_keys+=len(events)
            # Bind the complete sequence of native checkpoint leaves between releases as well.
            sections=receipt.split(b'\n\n')
            require(len(sections)>=4,'truncated native release')
            statefields=sections[1].splitlines()
            require(statefields[2]==f'index {j}'.encode(),'incorrect native output ordinal')
            state=b64decode(statefields[1].removeprefix(b'extra '),validate=True)
            outputs.append_leaf(TreeHash.leaf(state))
            checkpoint=sections[2].splitlines()
            require(int(checkpoint[1])==j+1 and b64decode(checkpoint[2],validate=True)==outputs.root(),
                    'forked native output checkpoint')
            pin=dict(Size=t,Raw=raw.root().hex(),Map=root.hex())
            points.append(dict(**pin,Windows={KEY:dict(Keys=b64encode(receipt).decode(),Pages=[])}))
            pins.append(pin)
    signed,historical=decode((DEST/'original-source').read_bytes())
    size=authenticate_raw('go',raw.count,raw.root(),[signed,[historical]],go)
    scopes(points,pins)
    return dict(epochs=stages,records=raw.count,touched_keys=total_keys,external_size=size,final_native=root.hex(),
                final_raw=raw.root().hex(),approved_wasm=trust.policy.hex())


def assay():
    generate()
    charges=json.loads((DEST/'charges.json').read_bytes())
    stages=charges['epochs']
    # Hold raw and output authority fixed. Compare whole-compressed envelopes as well as split transport.
    for framing in ('split_zstd','joint_zstd'):
        for family,kinds in [('base',KINDS[:4]),('with_shape',KINDS)]:
            chosen=[min(kinds,key=lambda k:r['sizes'][k][framing]) for r in stages]
            charges[family+'_'+framing]=dict(schedule=chosen,bytes=charges['common_external_bytes']+
                sum(r['sizes'][k][framing] for r,k in zip(stages,chosen,strict=True)))
    runs={}
    for name,chosen in [('base',charges['base_joint_zstd']['schedule']),('best',charges['with_shape_joint_zstd']['schedule']),
                        ('all_shape',['shape']*len(CUTS))]:
        start=perf_counter()
        result=run([sys.executable,__file__,'read',*chosen],capture_output=True,text=True)
        require(result.returncode==0,'detached native transition failed: '+result.stderr[-2400:])
        runs[name]=json.loads(result.stdout)
        runs[name]['whole_subprocess_seconds']=perf_counter()-start
    charges['verified']=runs
    (DEST/'report.json').write_text(json.dumps(charges,indent=2)+'\n')
    print(json.dumps({k:v for k,v in charges.items() if k not in ('epochs','verified')},indent=2))


if __name__=='__main__':
    if sys.argv[1:2]==['read']:
        print(json.dumps(read(sys.argv[2:])))
    else:
        assay()
