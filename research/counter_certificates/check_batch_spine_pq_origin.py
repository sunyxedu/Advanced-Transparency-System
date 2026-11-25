"""A prospective ML-DSA raw log, with newly generated authority and independently replayed stateful semantics."""

from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import process_time,perf_counter

from backward_radix_frame import assignments
from backward_radix_frame_wire import unpack as unpack_hints
from batch_spine_service import Archive
from batch_spine_update_wire import apply_transition
from bench_backward_radix_updates import unwrap
from check_ct_certified_service import policy
from check_matched_vindex_pages import save_report
from check_shared_window_genesis import config
from check_version_page_service import load
from compare_backward_origin import answer_hash
from compare_backward_workload import AREA as ORIGINAL,compress,decompress
from bench_batch_spine_service import OUT as SP,point_result
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode
from packed_digit_runs import require
from rank_page_cover import Directory
from rank_page_batches import MLDSA44


HERE=Path(__file__).resolve()
ROOT=HERE.parents[2]
OUT=ROOT/'tmp/batch-spine-pq-2026-11-25'
LIB=ROOT/'tmp/incidence-directory-2026-11-25/.pq-suite'


def signer():
    if LIB.is_dir():sys.path.insert(0,str(LIB))
    return MLDSA44()


def claim(context,e,n,previous,raw):
    return encode([b'SpPQlog1',context,e,n,previous,raw])


def fork(context,public,a,b,scheme):
    msg,sig=a;other,confirm=b
    require(scheme.verify(public,msg,sig) and scheme.verify(public,other,confirm),"unlicensed neighboring view")
    x,y=decode(msg),decode(other)
    require(x[:2]==y[:2]==[b'SpPQlog1',context] and x[2]==y[2],"not the same prospective log event")
    return x!=y


def read(cfg,blob,*,from_proof):
    context,public,policy_hash,wasm,driver=cfg
    records,items,updates,questions=decompress(blob)
    require(sha256(Path(wasm).read_bytes()).digest()==policy_hash,"unregistered mapper")
    scheme=signer();raw=Directory(TreeHash,True);archive=Archive()
    previous=sha256(encode([b'SpPQgen1',context])).digest()
    heads=[archive.history.heads[0]]
    start=0;verify_cpu=0;project_cpu=0;directory_cpu=0
    with policy(Path(driver),Path(wasm),policy_hash) as project:
        for i,((end,root,sig),hint) in enumerate(zip(items,updates,strict=True),1):
            require(type(end) is int and start<=end<=len(records),"wrong prospective raw boundary")
            msg=claim(context,i,end,previous,root)
            t=process_time()
            require(scheme.verify(public,msg,sig),"invalid prospective raw operator signature")
            verify_cpu+=process_time()-t
            groups=defaultdict(list)
            t=process_time()
            for offset in range(start,end,128):
                batch=records[offset:min(offset+128,end)]
                mapped=project(batch)
                require(len(batch)==len(mapped),"incomplete source mapping")
                for p,(r,names) in enumerate(zip(batch,mapped,strict=True),offset):
                    raw.append_leaf(TreeHash.leaf(r))
                    for k in set(names):groups[k].append(p)
            require(raw.root()==root,"different admitted raw log")
            project_cpu+=process_time()-t
            t=process_time()
            if from_proof:
                old=heads[-1];h,material=decode(unwrap(hint))
                changes=assignments(old.slots,start,end,groups,unpack_hints(groups,h))
                new=apply_transition(old,changes,material)
            else:new=archive.publish(end,groups)
            heads.append(new);directory_cpu+=process_time()-t
            previous=sha256(msg).digest();start=end
    require(start==len(records),"unlicensed trailing raw rows")
    gold=[]
    for q,packet in questions:
        _,e,n,r,_=q
        require(0<e<len(heads) and items[e-1][:2]==[n,r],"different prospective old raw scope")
        gold.append(answer_hash(point_result(heads[e],q,packet,(n,r))))
    return dict(roots_sha256=sha256(encode([h.wire() for h in heads])).hexdigest(),answers=gold,verify_cpu=verify_cpu,
                source_raw_and_mapper_host_cpu=project_cpu,directory_cpu=directory_cpu,epochs=len(items),mode='bridge' if from_proof else 'replay')


def run(case):
    _,dates,records,raw,_,_,_=load(case);suite=signer();public,sk=suite.new_key()
    _,trust,_,wasm,driver,_=config('go' if case.startswith('go') else 'sabre')
    context=sha256(encode([b'local-new-operator',case.encode(),public,trust.policy])).digest()
    initial=sha256(encode([b'SpPQgen1',context])).digest();link=initial;items=[];sign_s=0
    for i,end in enumerate(dates,1):
        root=raw.at(end).root;msg=claim(context,i,end,link,root)
        t=process_time();sig=suite.sign(sk,msg);sign_s+=process_time()-t
        require(suite.verify(public,msg,sig),"failed true prospective signing")
        items.append([end,root,sig]);link=sha256(msg).digest()
    src=ORIGINAL/case;qs=decode((src/'schedule').read_bytes())
    selected=[i for i,q in enumerate(qs) if (q[0],q[1]) in (('mixed',len(dates)),('absence',1))]
    expected=json.loads((src/'comparison.json').read_bytes())['prices']
    questions=[[qs[i],(SP/case/'direct'/f'query-{i}').read_bytes()] for i in selected]
    cfg=[context,public,trust.policy,str(wasm.resolve()),str(driver.resolve())]
    evidence=decode((SP/case/'direct'/'updates').read_bytes())
    result=dict(case=case,algorithm='ML-DSA-44',registered_public_bytes=len(public),signature_bytes=sum(len(c[2]) for c in items),
                code_sha256=trust.policy.hex(),locally_registered_new_raw_operator=True,sign_cpu=sign_s)
    with TemporaryDirectory() as name:
        folder=Path(name);config_file=folder/'registry';config_file.write_bytes(encode(cfg))
        for mode in ('bridge','replay'):
            data,codec=compress([records,items,evidence if mode=='bridge' else [None]*len(dates),questions],major=True)
            t=perf_counter()
            run=subprocess.run([sys.executable,HERE,'receive',config_file,mode],cwd=folder,input=data,capture_output=True)
            require(run.returncode==0,run.stderr.decode()[-900:])
            v=json.loads(run.stdout);v.update(fresh_wall=perf_counter()-t,complete_input=len(data),codec=codec)
            require(v['answers']==[expected[i]['answers_sha256'] for i in selected],"different original answers on prospective log")
            result[mode]=v
    require(result['bridge']['roots_sha256']==result['replay']['roots_sha256'],"incorrect fully replayed semantic roots")
    end,root,sig=items[0];first=claim(context,1,end,initial,root)
    changed=bytearray(root);changed[0]^=1;other=claim(context,1,end,initial,bytes(changed))
    require(fork(context,public,(first,sig),(other,suite.sign(sk,other)),suite),"missed two signed views of this one test key")
    require(not suite.verify(public,other,sig),"a mutated raw checkpoint retained the old signature")
    result['two_valid_conflicting_heads_detected']=True
    save_report(OUT/case/'report.json',result);print(case,len(public),result['signature_bytes'],result['bridge']['complete_input'],flush=True)


if __name__=='__main__':
    if sys.argv[1]=='receive':
        print(json.dumps(read(decode(Path(sys.argv[2]).read_bytes()),sys.stdin.buffer.read(),from_proof=sys.argv[3]=='bridge')))
    else:run(sys.argv[1])
