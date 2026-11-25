"""Check all old signed contexts, chosen complete proof modes, real membership and deliberate boundary substitutions."""

from base64 import b64encode
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import json
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_causal_native_archive import authority
from compare_backward_origin import answer_hash,check_input
from compare_backward_workload import AREA,compress,decompress
from compare_backward_service import receive,unpack
from external_prefix_caps import decode,encode
from packed_digit_runs import require


def signed_native(case,dates,scopes):
    _,receipts,operator,offline=authority(case,dates)
    by_end={s[0]:s for s in scopes};views=[];pins=[]
    for n,windows in receipts:
        s=by_end[n];point={'Size':n,'Raw':s[1].hex(),'Map':s[5].hex()}
        rows={k:{'Keys':b64encode(key).decode(),'Pages':[b64encode(x).decode() for x in pages]} for k,(key,pages) in windows.items()}
        views.append(dict(**point,Windows=rows));pins.append(point)
    require(pins,'missing captured original native signed checkpoints')
    with TemporaryDirectory() as tmp:
        p=Path(tmp)/'pins';p.write_text(json.dumps(pins))
        args=[str(offline.resolve()),str(operator.resolve()),str(p)]+([] if case.startswith('go') else [case])
        r=subprocess.run(args,input=json.dumps(views).encode(),cwd=tmp,capture_output=True)
        require(r.returncode==0,'stock signature on original VIndex evidence failed: '+r.stderr.decode()[-320:])
    return dict(dated_checkpoints=len(pins),dates=[p['Size'] for p in pins],physical_scope_key_sha256=sha256(operator.read_bytes()).hexdigest(),
                stock_native_checks=json.loads(r.stdout),captured_response_bytes=len(encode(receipts)))


def rejects(call):
    try:call()
    except (ValueError,AssertionError,TypeError,IndexError,KeyError,AttributeError) as problem:
        return str(problem)[:140]
    raise ValueError('accepted a different original row, scope, proof or answer')


def check(case):
    f=AREA/case;qs=decode((f/'schedule').read_bytes())
    prices=json.loads((f/'comparison.json').read_bytes())
    sources=json.loads((f/'source.json').read_bytes());e=sources[-1]['epoch']
    scopes=decode((f/f'compile-{e}.scopes').read_bytes());dates=[s[0] for s in scopes]
    cfg=decode((f/'public.cfg').read_bytes())
    runner=Path(__file__).with_name('compare_backward_service.py').resolve()
    for suffix in ('','.guard'):
        with TemporaryDirectory() as fresh:
            proc=subprocess.run([sys.executable,runner,f/f'compile-{e}.scopes',f/'schedule',f/'packets',suffix],
                                cwd=fresh,capture_output=True)
        require(proc.returncode==0,proc.stderr.decode(errors='replace')[-700:])
        for idx,arm,gold,seconds in decode(proc.stdout):
            p=prices['prices'][idx]
            require(gold==p['answers_sha256'],'final independent receiver disagrees')
            score=p['arms'][arm]
            if suffix:score=score['guard_only']
            score['fresh_cpu_ms']=seconds*1000
    (f/'comparison.json').write_text(json.dumps(prices,indent=2)+'\n')
    auth=signed_native(case,dates,scopes)
    reruns={}
    for item in sources:
        j=item['epoch'];m='compile' if j==e else 'direct'
        direct=json.loads((f/f'{m}-{j}.json').read_bytes())
        relevant=[(i,row) for i,row in enumerate(prices['prices']) if row['epoch']==j]
        require(direct['checked_raw_prefix']==item['n'] and all(direct['direct_original_answer_sha256s'][f'{j}-{row["label"]}']==row['answers_sha256']
                for i,row in relevant),'strict old-head, source-only direct reader disagreed')
        reruns[j]=dict(n=item['n'],actual_cold_raw_bytes=item['source_bytes'],raw_payload_bytes=item['raw_payload_bytes'],
                       actual_source_direct_wall_s=direct['source_decode_signature_and_wasm_wall_s'],compared_batches=len(relevant))
    qindex=next(i for i,q in enumerate(qs) if q[0]=='mixed' and q[1]==e)
    q=qs[qindex];scope=scopes[e-1];negative={}
    for arm,root_ordinal in [('rd',3),('hyp',4),('vi',5),('fq',6),('avl',7)]:
        packet=(f/'packets'/f'{qindex}.{arm}').read_bytes()
        semantic,common=unpack(packet)
        result=receive(scope,q,packet)
        require(answer_hash(result)==prices['prices'][qindex]['answers_sha256'],'corrupted stored packet')
        errors={}
        wrong_scope=deepcopy(scope)
        if arm in ('fq','avl'):
            wrong_scope[root_ordinal][-1]=bytes(32)
        else:wrong_scope[root_ordinal]=bytes(32)
        errors['same_raw_wrong_semantic_root']=rejects(lambda:receive(wrong_scope,q,packet))
        stale=deepcopy(q);stale[3]=scopes[0][1]
        errors['wrong_old_raw_pin']=rejects(lambda:receive(scope,stale,packet))
        wrong=deepcopy(common)
        if len(wrong[1])==2 and isinstance(wrong[1][0],list):wrong[1][0][0]+=b'!'
        else:wrong[1][0]+=b'!'
        errors['substituted_raw_body']=rejects(lambda:receive(scope,q,compress([semantic,wrong])[0]))
        bad_refs=deepcopy(common);a=next(i for i,row in enumerate(bad_refs[3]) if row);bad_refs[3][a]=b''
        errors['removed_answer']=rejects(lambda:receive(scope,q,compress([semantic,bad_refs])[0]))
        wrong_q=deepcopy(q);idx=next(i for i,r in enumerate(result) if r);moved=wrong_q[4][idx]
        moved[1]=moved[2]
        errors['at_exact_upper_boundary']=rejects(lambda:receive(scope,wrong_q,packet))
        if arm=='hyp':
            altered=deepcopy(semantic);v=altered[1][1]
            if v[2]:v[2]=v[2][32:]
            else:v[1][0][-1]+=b'\0'
            errors['missing_real_chronological_sibling_or_pointer']=rejects(lambda:receive(scope,q,compress([altered,common])[0]))
        negative[arm]=errors
    first=sources[0]['epoch']
    early=decode((f/f'public-{first}.cfg').read_bytes())
    small=decompress((f/f'source-{first}').read_bytes());small[2][0]+=b'!'
    source_bad=rejects(lambda:check_input(early,small))
    totals={}
    for arm in ('rd','hyp','vi','fq','avl'):
        rows=prices['prices']
        active=[z for z in rows if z['label']!='empty']
        totals[arm]=dict(complete_bytes=sum(v['arms'][arm]['bytes'] for v in rows),nontrivial_batches=len(active),
            wins_over_backwards=sum(v['arms'][arm]['bytes']<v['arms']['rd']['bytes'] for v in active),
            backward_wins=sum(v['arms'][arm]['bytes']>v['arms']['rd']['bytes'] for v in active),
            tied=sum(v['arms'][arm]['bytes']==v['arms']['rd']['bytes'] for v in active),
            total_fresh_verifier_cpu_ms=sum(v['arms'][arm]['fresh_cpu_ms'] for v in rows),
            total_measured_sha256=sum(v['arms'][arm].get('sha256_calls',0) for v in rows))
    report=dict(actual_old_source_direct=reruns,captured_stock_native_scope=auth,rejected_roles=negative,
                changed_fully_observed_raw_source=source_bad,total_held_responses=totals)
    (f/'audit.json').write_text(json.dumps(report,indent=2)+'\n');print(case,totals,flush=True)


if __name__=='__main__':check(sys.argv[1])
