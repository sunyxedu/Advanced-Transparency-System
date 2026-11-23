"""Exercise one original first-reader packet for every retrospective layout and the no-directory control."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_causal_cochange_origin import HOST,public
from check_extended_source_queries import cold,native,questions
from check_lifetime_transpose import AREA
from check_lifetime_transpose_source import answer_hash
from check_original_anchor_source import actual
from check_shared_window_service import wanted
from detached_graph_read import Trust
import external_prefix_caps as caps
import lifetime_fused_source as fused
import lifetime_transpose_source as source
from multihead_repair_receiver import transport
from packed_digit_runs import require
from public_repair_service import wire


SCRIPT=Path(__file__).resolve()


def current(case,n):
    if (case,n)==('go',189):
        from margin_source import AREA as margin_area
        from original_extension_indexes import build_case
        folder=margin_area/'extension'
        s=build_case(case,n,folder=folder)
        parent=folder/case/str(n)/'published'/str(len(s.views['ordinary'])-1)/'source.receipt'
        return s,parent,s.signature
    s,_,parent,signed=actual(case,n)
    return s,parent,signed


def queries(s):
    qs=questions(s,'ordinary',False)+questions(s,'ordinary',True)
    common=max({name for labels in s.labels for name in labels},
               key=lambda k:(sum(k in labels for labels in s.labels),k))
    for e,v in enumerate(s.views['ordinary'][1:],1):
        p=v.size-1
        qs.append([e,p,s.tree.at(p).root,common,max(0,p-4),p,True,v.mapping])
    return qs


def flip_record(value,target):
    if type(value) is bytes:
        offset=value.find(target)
        if offset>=0:
            i=offset+len(target)-1
            return value[:i]+bytes([value[i]^1])+value[i+1:],True
    elif type(value) is list:
        for i,item in enumerate(value):
            changed,found=flip_record(item,target)
            if found:
                return value[:i]+[changed]+value[i+1:],True
    return value,False


def child(mode):
    get=lambda name:Path(name).read_bytes()
    trust=Trust(*caps.decode(get('trust')))
    qs=caps.decode(get('questions'))
    packet=get('packet')
    host,notes=Path('host').resolve(),Path('notes').resolve()
    supplied=dict(mapper=(Path('mapper').resolve(),Path('wasm').resolve()),
                  public_calendar=caps.decode(get('calendar')),authority=get('authority').decode())
    if mode=='inspect':
        answers,p=fused.read_projection(trust,host,notes,qs,packet,**supplied)
        headers={}
        for profile in ('linear','linear-density','sqrt','dyadic','stable','flat','grouped'):
            _,_,_,header,_=source.register_projection(trust,profile,p)
            headers[profile]=source.header_hash(header).hex()
        print(json.dumps(dict(answer=answer_hash(answers).hex(),headers=headers,
            original_views=[v.encode().hex() for v in p.binary_views],tiles=sum(len(m.roots) for m in p.manifests),
            intervals=sum(len(m.rows) for m in p.manifests),frames=len(p.manifests))))
    else:
        try:
            answers,enrollment=source.read_first(trust,host,notes,qs,packet,method='linear-density' if mode=='enroll' else None,**supplied)
        except ValueError:
            require(mode=='reject','rejected an honest cold packet')
            print('rejected')
            return
        require(mode!='reject','accepted a changed cold input')
        print(answer_hash(answers).hex(),source.header_hash(enrollment[3]).hex() if enrollment else '-')


def check(case,n):
    s,parent,signed=current(case,n)
    graph,_,wasm,driver,notes=public(case)
    qs=queries(s)
    answers=tuple(wanted(s,qs))
    expected=answer_hash(answers).hex()
    old=json.loads((AREA/f'{case}{n}-source.json').read_text())
    require(old['answer_sha256']==expected and old['original_queries']==len(qs),'cohort changed since original BI control')
    original=native(s,'ordinary',qs)
    require(tuple(cold(s,'ordinary',qs,original))==answers,'genuine original BI returned a different answer')
    values={p:record for result in answers for p,record in result}
    received=max(values.values(),key=len)
    early=next(i for i,q in enumerate(qs) if q[1]<s.views['ordinary'][q[0]].size)
    positive_latest=sum(bool(result) and q[6] for q,result in zip(qs,answers,strict=True))
    absent=sum(q[3]==b'unregistered-original-case-key' and not result for q,result in zip(qs,answers,strict=True))
    require(positive_latest and absent and any(not q[6] and ans for q,ans in zip(qs,answers,strict=True)),
            'expected hits, historical misses, latest and full windows')
    calendar=[v.size for v in s.views['ordinary'][1:]]
    alternatives=fused.packed_choices(s,parent.read_bytes(),signed,qs,allow_replay=True,public_calendar=calendar)
    held_carry=[key for key in alternatives if fused.permitted('carry',key)]
    best=min(held_carry,key=lambda name:len(alternatives[name][1]))
    output=AREA/(f'{case}{n}-fused')
    output.mkdir(exist_ok=True)
    stats={}
    with TemporaryDirectory() as td:
        d=Path(td)
        (d/'trust').write_bytes((graph/'trust').read_bytes())
        (d/'host').symlink_to(HOST.resolve())
        (d/'notes').symlink_to(notes.resolve())
        (d/'wasm').symlink_to(wasm.resolve())
        (d/'mapper').symlink_to(driver.resolve())
        (d/'calendar').write_bytes(caps.encode(calendar))
        def invoke(action,requests,packet):
            (d/'questions').write_bytes(caps.encode(requests))
            (d/'packet').write_bytes(packet)
            process=subprocess.run([sys.executable,SCRIPT,'child',action],cwd=d,capture_output=True)
            require(process.returncode==0,process.stderr.decode(errors='replace'))
            return process.stdout.decode().strip()
        registered={name:v['registered_pin'] for name,v in old['layouts'].items()}
        for name,(codec,packet) in alternatives.items():
            (d/'authority').write_bytes(b'canonical' if name=='raw-canonical' else b'carry')
            (output/(name+'.cold')).write_bytes(packet)
            snapshot=json.loads(invoke('inspect',qs,packet))
            require(snapshot['answer']==expected and snapshot['headers']==registered
                    and snapshot['original_views']==[v.encode().hex() for v in s.views['ordinary']],
                    'different fresh answer, original inputs or subsequent warm capability')
            require(invoke('answer',qs,packet)==expected+' -','answer-only receiver changed')
            fields=transport(packet)
            fields[3],found=flip_record(fields[3],received)
            require(found and invoke('reject',qs,wire(fields))=='rejected','altered original body survived')
            for col in (2,7):
                different=[list(q) for q in qs]
                different[early][col]=bytes(32)
                require(invoke('reject',different,packet)=='rejected','accepted changed old raw or BI pin')
            stats[name]=dict(bytes=len(packet),codec=codec,sha256=sha256(packet).hexdigest())
            if name=='raw-canonical':
                (d/'authority').write_bytes(b'carry')
                require(invoke('reject',qs,packet)=='rejected','unauthenticated calendar accepted as a CARRY receipt')
            elif name=='raw-carry':
                fields=transport(packet)
                fields[3][1][0]+=1
                require(invoke('reject',qs,wire(fields))=='rejected','accepted incorrect actual source calendar')
        (d/'authority').write_bytes(b'carry')
        require(invoke('enroll',qs,alternatives[best][1])==expected+' '+registered['linear-density'],
                'first reader returned a different warmed context')
    result=dict(case=case,size=n,requests=len(qs),positive_latest=positive_latest,absent=absent,
        distinct_records=len(values),bytes_of_returns=sum(map(len,values.values())),answer_sha256=expected,
        epochs=snapshot['frames'],versions=snapshot['intervals'],tiles=snapshot['tiles'],packets=stats,best=best,
        original_BI_bytes=old['independent_BI_cold'],previous_linear_density_bytes=old['layouts']['linear-density']['cold_bytes'],
        verified_layout_headers=registered,negatives_per_packet=['returned body','old raw','old BI'])
    (output/'verified.json').write_text(json.dumps(result,indent=2)+'\n')
    print(case,n,stats,best,flush=True)


if __name__=='__main__':
    if sys.argv[1]=='child':
        child(sys.argv[2])
    else:
        check(sys.argv[1],int(sys.argv[2]))
