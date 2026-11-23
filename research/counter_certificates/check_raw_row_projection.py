"""Run matched original-WASM service over a conventional whole-row selective-disclosure proof."""

import argparse
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

from build_raw_row_projection import ROOT,HOST,ID
from check_extended_source_queries import questions
from check_shared_native_histories import obtain
from check_shared_window_genesis import config
from check_shared_window_service import wanted
import external_prefix_caps as caps
from multihead_repair_receiver import best_transport,transport
from native_reorder_tape import natural
from packed_digit_runs import require
import partial_raw_gap_service as gaps
from partial_wasm_guard import ROOT as GUARD_ROOT
import raw_row_projection as rows
import row_projection_transport as columns
import shared_window_genesis as genesis
import shared_window_genesis_head as signed
from shared_window_service import release,pack_questions,read_questions
import shared_window_codec as codec


ENTRY=Path(__file__).resolve()


def material(case,n,budget):
    original=GUARD_ROOT/(case+str(n))/('b'+str(budget))
    chosen=caps.decode((original/'schedule').read_bytes())
    s=obtain(case,n)
    d=ROOT/(case+str(n));d.mkdir(exist_ok=True,parents=True)
    return d,original,s,chosen


def sets(s):
    dates=[v.size for v in s.views['ordinary'][1:]]
    for j,end in enumerate(dates):
        for role in ('ordinary','grouped'):
            q=[v for v in questions(s,role,False) if v[0]<=j+1]
            aux=release(role,s.views[role][j+1])[2]
            absent=b'gap-proof-control-absent'
            key=next((sorted(v)[0] for v in s.labels[:end] if v),absent)
            q.extend([j+1,end,s.tree.at(end).root,k,0,end,latest,aux] for k in (absent,key) for latest in (False,True))
            yield f'{role}-{end}-sparse',role,dates[:j+1],q
            frequency=Counter(k for names in s.labels[:end] for k in set(names))
            rare=min(frequency,key=lambda v:(frequency[v],v)) if frequency else absent
            popular=max(frequency,key=lambda v:(frequency[v],v)) if frequency else absent
            few=[]
            for t in range(j+2):
                size,old,held=release(role,s.views[role][t])
                few.extend([t,size,old,k,0,size,latest,held] for k,latest in ((rare,False),(popular,True),(absent,False)))
            yield f'{role}-{end}-few',role,dates[:j+1],few
            if j==len(dates)-1:
                yield f'{role}-{end}-all',role,dates,s.requests[role]


def dense_indices(s):
    outputs=[{i for ans in wanted(s,s.requests[role]) for i,_ in ans} for role in ('ordinary','grouped')]
    require(outputs[0]==outputs[1],'need separate dense residuals for divergent roles')
    return outputs[0]


def make(case,n,budget):
    d,_,s,schedule=material(case,n,budget)
    positions=dense_indices(s)
    entries,job,journal,tree,work=rows.prepare(s.raw,schedule)
    native,_,_,_,_=gaps.prepare(s.raw,schedule)
    for (size,mask,leaf,shown),(encoded,_) in zip(entries,native,strict=True):
        row,expected_mask,expected_leaf,_=gaps.opened(encoded)
        actual_mask=bytes(0 if j//8<len(mask) and mask[j//8] & (1 << (j%8)) else 1 for j in range((size+64)//64))
        require(leaf==expected_leaf and expected_mask==actual_mask and
                b''.join(row[a:b] for hidden,a,b in rows.chunks(size,mask) if not hidden)==shown,
                'different original leaf, mask or exposed bytes than the gap certificate')
    _,dense_job,dense_journal,_,dense_work=rows.prepare([s.raw[i] for i in range(n) if i not in positions],
                       [schedule[i] for i in range(n) if i not in positions])
    tests={'all':(job,journal,work),'dense':(dense_job,dense_journal,dense_work)}
    for name,(job,journal,work) in tests.items():
        (d/(name+'.job')).write_bytes(job);(d/(name+'.journal')).write_bytes(journal)
        (d/(name+'.prepared.json')).write_text(json.dumps(dict(work,witness_bytes=len(job),
                  checked_same_gap_rows=len(entries),schedule_sha256=sha256(caps.encode(schedule)).hexdigest()),indent=2)+'\n')
    print(n,len(positions),tree.count,flush=True)


def pack_cases(case,n,budget,warm_only=False):
    d,original,s,schedule=material(case,n,budget)
    entries,_,expected,tree,_=rows.prepare(s.raw,schedule)
    remove=dense_indices(s)
    _,_,dense_expected,dense_tree,_=rows.prepare([s.raw[i] for i in range(n) if i not in remove],
                                [schedule[i] for i in range(n) if i not in remove])
    if not warm_only:
        for name,journal in [('all',expected),('dense',dense_expected)]:
            require((d/(name+'.verified')).read_bytes()==journal,'missing stock-verified row evidence')
    counter={};literals={};prices={}
    for label,role,dates,q in sets(s):
        sub=d/label;sub.mkdir(exist_ok=True)
        gap=original/label
        answers=wanted(s,q);positions={p for ans in answers for p,_ in ans};end=dates[-1]
        query=codec.encode(pack_questions(q))[0];expected=caps.encode([sha256(caps.encode(v)).digest() for v in answers])
        for name,content in [('dates',caps.encode(dates)),('req',query),('expected',expected)]:
            (sub/name).write_bytes(content)
            if (gap/name).exists():require((gap/name).read_bytes()==content,'different original comparator '+name)
        signal=signed.prove(s.trust.origin,s.signature,s.tree,end,s.notes)
        if (gap/'raw-control').exists():
            literal=(gap/'raw-control').read_bytes()
        elif end in literals:literal=literals[end]
        else:
            literal=min((best_transport([b'RGfull01',signal,dates,k,genesis.record_tape(s.raw[:end],k)])[0]
                         for k in range(3)),key=len)
        literals[end]=literal
        tag,sig,ds,kind,tape=transport(literal)
        require(tag==b'RGfull01' and sig==signal and ds==dates and genesis.records(tape,kind,end)==list(s.raw[:end]),
                'invalid matched strongest literal control')
        (sub/'literal').write_bytes(literal)
        arms={}
        leftovers=[rows.fact(length,mask,leaf,vis) for i,(length,mask,leaf,vis) in enumerate(entries[:end])
                   if any(mask) and i not in positions]
        shared_dense=(len(leftovers)==1 and dense_tree.count==1 and leftovers[0]==dense_tree.root())
        for mode in ((0,1,2) if shared_dense else (0,1)):
            small=mode==2;table=dense_tree if small else tree;name='dense' if small else 'all'
            receipt=b'' if warm_only else (d/(name+'.receipt')).read_bytes()
            obj=rows.build_delivery(entries,s.raw,table,end,positions,dates,q,signal,receipt,reuse_outputs=mode)
            warm=list(obj);warm[3]=b''
            encoded,codec_name=columns.best(warm,q,memo=prices);(sub/f'warm-{mode}').write_bytes(encoded)
            arm=dict(warm=len(encoded),warm_codec=codec_name,opaque_table_words=len(obj[4])//32)
            if not warm_only:
                encoded,codec_name=columns.best(obj,q,memo=prices);(sub/f'cold-{mode}').write_bytes(encoded)
                arm.update(cold=len(encoded),cold_codec=codec_name,receipt_bytes=len(obj[3]),proof=name)
            arms[mode]=arm
        counter[label]=dict(requests=len(q),positions=len(positions),raw_output_bytes=sum(len(s.raw[i]) for i in positions),
                            literal=len(literal),arms=arms)
    filename='warm-prices.json' if warm_only else 'prices.json'
    (d/filename).write_text(json.dumps(counter,indent=2)+'\n')
    print(case,n,len(counter),flush=True)


def child(case,role,folder,packet):
    _,trust,_,_,_,go=config(case)
    guard=GUARD_ROOT/case/'guard'/'check';profile=json.loads((guard.parent/'profile.json').read_bytes())
    require(profile['policy']==trust.policy.hex() and sha256(guard.read_bytes()).hexdigest()==profile['sha256'],
            'different original guarded WASM implementation')
    dates=caps.decode((folder/'dates').read_bytes());q=read_questions(codec.decode((folder/'req').read_bytes()))
    installed=Path('installed.journal')
    ans,work=rows.read(trust,role,dates,q,columns.restore(transport((folder/packet).read_bytes()),q,expected_dates=dates),ID.read_text().strip(),
                       Path('stock-verifier').resolve(),guard,go,installed=installed.read_bytes() if installed.exists() else None)
    return caps.encode([sha256(caps.encode(v)).digest() for v in ans]),work


def verify(case,n,budget):
    d=ROOT/(case+str(n));all_prices=json.loads((d/'prices.json').read_bytes());checked={}
    store,_,_,_,_,go=config(case);guard=GUARD_ROOT/case/'guard'/'check'
    for label,prices in all_prices.items():
        role=label.split('-')[0];area=(d/label).resolve();tests={}
        for mode,arm in prices['arms'].items():
            for variant in ('cold','warm'):
                name=f'{variant}-{mode}';cmd=[sys.executable,ENTRY,'child',case,str(n),str(budget),'--area',area,'--role',role,'--packet',name]
                with TemporaryDirectory() as folder:
                    tmp=Path(folder)
                    for src in (store/'trust',go,guard,guard.parent/'profile.json',ID):
                        dest=tmp/src;dest.parent.mkdir(exist_ok=True,parents=True);dest.symlink_to(src.resolve())
                    (tmp/'stock-verifier').symlink_to(HOST.resolve())
                    if variant=='warm':(tmp/'installed.journal').symlink_to((d/(arm['proof']+'.verified')).resolve())
                    before=perf_counter();p=subprocess.run(cmd,cwd=tmp,capture_output=True)
                    if p.returncode:raise RuntimeError(p.stderr.decode())
                    require(p.stdout==(area/'expected').read_bytes(),'detached results differ from true original BI/BG2')
                    tests[name]=dict(seconds=perf_counter()-before,**json.loads(p.stderr))
        checked[label]=tests
    (d/'checked.json').write_text(json.dumps(checked,indent=2)+'\n');print(case,n,len(checked),flush=True)


def negative(case,n,budget):
    d=ROOT/(case+str(n));area=d/f'ordinary-{n}-few'
    _,trust,_,_,_,go=config(case);guard=GUARD_ROOT/case/'guard'/'check'
    q=read_questions(codec.decode((area/'req').read_bytes()));dates=caps.decode((area/'dates').read_bytes())
    base=columns.restore(transport((area/'warm-0').read_bytes()),q);good=(d/'all.verified').read_bytes()
    def run(packet,request=q,journal=good):
        return rows.read(trust,'ordinary',dates,request,packet,ID.read_text().strip(),HOST,guard,go,installed=journal)
    baseline,work=run(base)
    require(caps.encode([sha256(caps.encode(v)).digest() for v in baseline])==(area/'expected').read_bytes(),'wrong negative baseline')
    borrowed={p for p,_ in base[5]};unexpected=[]
    for i,encoded in enumerate(base[2]):
        if i in borrowed or i==0:continue
        r=BytesIO(encoded);length=natural(r);mask=rows.get_mask(r,length)
        if any(mask) and len(r.read())>32:
            bad=list(base);bad[2]=list(base[2]);bad[2][i]=encoded[:-1]+bytes([encoded[-1]^1]);unexpected.append(('visible byte under unchanged signed native hash',bad,q,good));break
    require(unexpected,'missing ordinary nonreturned visible byte')
    if base[5]:
        bad=list(base);bad[5]=list(base[5]);p,blob=bad[5][0];bad[5][0]=[p,bytes([blob[0]^1])+blob[1:]]
        unexpected.append(('substituted returned original bytes',bad,q,good))
    mutated=[list(v) for v in q];mutated[-1][-1]=bytes(32);unexpected.append(('different application-held old BI',base,mutated,good))
    unexpected.append(('different genuine projection table',base,q,(d/'dense.verified').read_bytes()))
    reasons={}
    for why,v,ask,context in unexpected:
        try:run(v,ask,context)
        except (ValueError,subprocess.CalledProcessError) as error:reasons[why]=str(error)[:200]
        else:raise AssertionError('accepted '+why)
    checks=0
    for length in (0,1,62,63,64,65,126,127,128,129,190,191,192,255,1023):
        full=(length+1)//64
        for subset in range(1<<min(full,5)):
            omitted=[j for j in range(full) if subset & (1 << (j%5))]
            mask=rows.bitmap(length,[(j,1) for j in omitted]);reader=BytesIO(rows.mask_field(length,mask))
            assert rows.get_mask(reader,length)==mask and not reader.read(1)
            hidden={p for b,a,z in rows.chunks(length,mask) if b for p in range(a,z)}
            assert hidden=={p for p in range(length) if (p+1)//64 in omitted}
            checks+=1
    result=dict(rejected=reasons,edge_masks=checks,installed_rows=work['certified_rows'])
    (d/'negative.json').write_text(json.dumps(result,indent=2)+'\n');print(result,flush=True)


if __name__=='__main__':
    c=argparse.ArgumentParser(description=__doc__);c.add_argument('action',choices=('make','warm','pack','verify','child','negative'))
    c.add_argument('case');c.add_argument('n',type=int);c.add_argument('budget',type=int);c.add_argument('--area',type=Path)
    c.add_argument('--role');c.add_argument('--packet');a=c.parse_args()
    if a.action=='make':make(a.case,a.n,a.budget)
    elif a.action in ('warm','pack'):pack_cases(a.case,a.n,a.budget,warm_only=a.action=='warm')
    elif a.action=='verify':verify(a.case,a.n,a.budget)
    elif a.action=='negative':negative(a.case,a.n,a.budget)
    else:
        ans,work=child(a.case,a.role,a.area,a.packet);sys.stdout.buffer.write(ans);print(json.dumps(work),file=sys.stderr)
