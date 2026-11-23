"""Price and verify exact raw-byte and predicate-derived exclusions under real original historical roots."""

import argparse
from hashlib import sha256
from itertools import groupby
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from build_byte_row_projection import ROOT,ID,HOST
import byte_row_projection as body
from check_raw_row_projection import sets
from check_shared_native_histories import obtain
from check_shared_window_genesis import config
from check_shared_window_service import wanted
import external_prefix_caps as caps
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require
from partial_wasm_guard import ROOT as GUARDS,evaluate
import shared_window_genesis as genesis
import shared_window_genesis_head as signed
from shared_window_service import pack_questions,read_questions
import shared_window_codec as codec


ENTRY=Path(__file__).resolve();NEEDLES=(10,32,46,47)


def profile(s,case):
    if case=='go':
        import memchr_wasm_guard as needle
        from observation_byte_plan import plan
        labels,typed,freq=needle.profile(needle.ROOT/'check',s.raw,NEEDLES)
        masks=(tuple(None if v==128 else sum(1<<k for j,k in enumerate(NEEDLES) if v&(1<<j)) for v in row) for row in typed)
        details=dict(needles=NEEDLES,needle_loads=[freq[k] for k in NEEDLES])
    else:
        labels,seen=evaluate(GUARDS/case/'guard/check',s.raw)
        def classes():
            at=0
            for row in s.raw:
                yield tuple(None if seen[(at+i)//8] & (1<<((at+i)%8)) else 0 for i in range(len(row)))
                at+=len(row)
        masks=classes();details=dict(needles=[])
    require(labels==list(map(set,s.labels)),'actual approved singleton WASM differs')
    plans=[];before=after=0;literal=0
    for raw,required in zip(s.raw,masks,strict=True):
        plain=[]
        for ex,indices in groupby(range(len(raw)),key=required.__getitem__):
            points=list(indices)
            if ex is not None:plain.append((points[0],points[-1]+1,ex))
        literal+=sum(v is None for v in required);before+=len(body.encode_plan(len(raw),plain))
        if case=='go':
            alternative,_=plan(raw,required,mask_bytes=1)
            def footprint(pp):return len(body.encode_plan(len(raw),pp))+len(raw)-sum(b-a for a,b,_ in pp)
            chosen=min((alternative,plain),key=footprint)
        else:chosen=plain
        plans.append(chosen);after+=len(body.encode_plan(len(raw),chosen))
    return plans,dict(details,original_required_literals=literal,uncoalesced_shape_bytes=before,chosen_shape_bytes=after)


def guards(case,sparse_predicate=False):
    if case=='go':
        if sparse_predicate:
            import sparse_memchr_wasm_guard as sparse
            return sparse.ROOT/'check',(sparse.evaluate,(10,32),'intervals')
        import memchr_wasm_guard as needle
        return needle.ROOT/'check',(needle.evaluate,NEEDLES)
    return GUARDS/case/'guard-sparse/check',None


def drive(case,n,mode):
    s=obtain(case,n);dates=[v.size for v in s.views['ordinary'][1:]];plans,meta=profile(s,case)
    pages=body.prepare(s.raw,plans,dates);d=ROOT/(case+str(n));d.mkdir(exist_ok=True,parents=True)
    single=body.prepare(s.raw[:1],plans[:1],[1]);empty=body.prepare([],[],[0])
    if mode=='make':
        (d/'exact.job').write_bytes(pages.job);(d/'exact.journal').write_bytes(pages.journal)
        (d/'exact.prepared.json').write_text(json.dumps(dict(pages.work,page_counts=pages.counts,**meta),indent=2)+'\n')
        if case=='sabre':
            (d/'single.job').write_bytes(single.job);(d/'single.journal').write_bytes(single.journal)
        print(case,n,pages.work,meta,flush=True);return
    sealed=mode=='pack';receipt=(d/'exact.receipt').read_bytes() if sealed else b''
    if sealed:require((d/'exact.verified').read_bytes()==pages.journal,'different genuine byte disclosure')
    results={};identical={};literals={}
    for label,role,calendar,qs in sets(s):
        end=calendar[-1];area=d/label;area.mkdir(exist_ok=True)
        answers=wanted(s,qs);positions={p for ans in answers for p,_ in ans}
        source=signed.prove(s.trust.origin,s.signature,s.tree,end,s.notes)
        if end not in literals:
            candidates=(best_transport([b'RGfull01',source,calendar,k,genesis.record_tape(s.raw[:end],k)])[0] for k in range(3))
            literals[end]=min(candidates,key=len)
        oracle=caps.encode([sha256(caps.encode(a)).digest() for a in answers]);req=codec.encode(pack_questions(qs))[0]
        public=GUARDS/(case+str(n))/('p3657' if case=='sabre' else 'b0')/label
        if (public/'req').exists():
            require((public/'req').read_bytes()==req and (public/'expected').read_bytes()==oracle,'different original source queries')
        for name,data in [('req',req),('expected',oracle),('dates',caps.encode(calendar))]:(area/name).write_bytes(data)
        obj=body.delivery(pages,s.raw,end,positions,calendar,qs,source,receipt)
        trials={'':obj};left=[i for i in range(end) if i not in positions and pages.entries[i][1]]
        residual=empty if not left else single if case=='sabre' and left==[0] else None
        if residual is not None:
            other=b''
            if sealed and residual.tree.count:
                require(residual.journal==(d/'single.verified').read_bytes(),'different verified residual original')
                other=(d/'single.receipt').read_bytes()
            trials['-residual']=body.delivery(pages,s.raw,end,positions,calendar,qs,source,other,residual=residual)
        result=dict(requests=len(qs),positions=len(positions),literal=len(literals[end]))
        for suffix,choice in trials.items():
            warm=list(choice);warm[2]=b''
            for arm,value in [('warm',warm)]+([('cold',choice)] if sealed else []):
                key=sha256(caps.encode(value)).digest()
                if key not in identical:identical[key]=best_transport(value)
                wire,method=identical[key];(area/(arm+suffix)).write_bytes(wire)
                result[arm+suffix]=len(wire);result[arm+suffix+'_codec']=method
        results[label]=result
    (d/('prices.json' if sealed else 'warm-prices.json')).write_text(json.dumps(results,indent=2)+'\n')
    print(case,n,len(results),{k:v for k,v in results.items() if k.startswith('ordinary-'+str(n))},flush=True)


def read_case(case,role,area,variant,sparse_predicate=False):
    _,trust,_,_,_,go=config(case);guard,predicate=guards(case,sparse_predicate)
    profile=json.loads((guard.parent/'profile.json').read_bytes())
    require(profile['policy']==trust.policy.hex() and profile['sha256']==sha256(guard.read_bytes()).hexdigest(),'different original dependency checker')
    if predicate is not None:
        import memchr_wasm_guard as needle
        require(profile['wasm_function']==needle.WASM_FUNCTION and profile['c_function']==needle.C_FUNCTION,'different certified predicate')
    dates=caps.decode((area/'dates').read_bytes());qs=read_questions(codec.decode((area/'req').read_bytes()))
    j=Path('installed.journal').read_bytes() if variant.startswith('warm') else None
    obj=transport((area/variant).read_bytes());statistics={}
    if predicate is not None and sparse_predicate:
        callback,needles,layout=predicate
        def measured(binary,frames,classes):
            labels,stats=callback(binary,frames,classes,statistics=True);statistics.update(stats);return labels
        predicate=measured,needles,layout
    got,work=body.read(trust,role,dates,qs,obj,ID.read_text().strip(),Path('stock-verifier').resolve(),guard,go,
                       installed=j,predicate=predicate)
    return caps.encode([sha256(caps.encode(v)).digest() for v in got]),dict(work,**statistics)


def verify(case,n,sparse_predicate=False):
    d=ROOT/(case+str(n));scores=json.loads((d/'prices.json').read_bytes());result={}
    store,_,_,_,_,go=config(case);guard,_=guards(case,sparse_predicate)
    for label in scores:
        role=label.split('-')[0];area=(d/label).resolve();result[label]={}
        for arm in [v for v in ('cold','warm','cold-residual','warm-residual') if v in scores[label]]:
            with TemporaryDirectory() as temp:
                td=Path(temp)
                for f in (store/'trust',go,ID,guard,guard.parent/'profile.json'):
                    link=td/f;link.parent.mkdir(exist_ok=True,parents=True);link.symlink_to(f.resolve())
                (td/'stock-verifier').symlink_to(HOST.resolve())
                if arm.startswith('warm'):
                    journal=d/('single.verified' if arm.endswith('residual') else 'exact.verified')
                    if journal.exists():(td/'installed.journal').symlink_to(journal.resolve())
                    else:(td/'installed.journal').write_bytes(b'')
                command=[sys.executable,ENTRY,'read',case,str(n),'--role',role,'--area',area,'--variant',arm]
                if sparse_predicate:command.append('--sparse-predicate')
                p=subprocess.run(command,cwd=td,capture_output=True)
                if p.returncode:raise RuntimeError(p.stderr.decode())
                require(p.stdout==(area/'expected').read_bytes(),'different original historical outputs')
                result[label][arm]=json.loads(p.stderr)
    name='checked-sparse-predicate.json' if sparse_predicate else 'checked.json'
    (d/name).write_text(json.dumps(result,indent=2)+'\n');print(case,n,len(result),flush=True)


if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('mode',choices=('make','warm','pack','verify','read'))
    a.add_argument('case',choices=('go','sabre'));a.add_argument('n',type=int);a.add_argument('--area',type=Path)
    a.add_argument('--role');a.add_argument('--variant');a.add_argument('--sparse-predicate',action='store_true');x=a.parse_args()
    if x.mode=='read':
        answer,work=read_case(x.case,x.role,x.area,x.variant,x.sparse_predicate);sys.stdout.buffer.write(answer);print(json.dumps(work),file=sys.stderr)
    elif x.mode=='verify':verify(x.case,x.n,x.sparse_predicate)
    else:drive(x.case,x.n,x.mode)
