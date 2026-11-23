"""Match bulk temporal Patricia compilation and detached original queries to real and adversarial histories."""

import argparse
from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
from itertools import permutations
import json
from pathlib import Path
from random import Random
import resource
import subprocess
import sys
from types import SimpleNamespace
from tempfile import TemporaryDirectory
from time import perf_counter

import bulk_patricia_source as bulk
import bulk_patricia_timelines as timelines
import binary_historical_control as binary
from check_ct_certified_service import policy
from check_shared_native_histories import obtain
from check_shared_window_genesis import config
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
from packed_digit_runs import require
import shared_issuance_cover as issued
import shared_window_genesis as genesis
import shared_window_genesis_head as signature
import shared_window_service as service
from multihead_repair_receiver import best_transport,transport
import single_posting_merkle as pat


ROOT=Path('tmp/bulk-patricia-history-2026-11-23');ENTRY=Path(__file__).resolve()
HOST=Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host')


def chronological(raw,labels,dates):
    index=genesis.BinaryIndex();roots=[pat.EMPTY];leaves=[TreeHash.leaf(row) for row in raw];start=0
    for end in dates:
        pos=start
        def project(block):
            nonlocal pos
            out=labels[pos:pos+len(block)];pos+=len(block);return out
        index.frame(start,end,raw,leaves,project,set(),{},transport_batch=256)
        require(pos==end,'reference skipped original calls');roots.append(index.root);start=end
    return roots


def tiny():
    rng=Random(181);states=queries=0
    fixtures=[([list(pair) for pair in names],dates) for names,dates in [([],[]),([(),()],[0,1,2]),
              ([(b'a',b'a',b'b'),(),(b'b',b'a')],[1,1,3])]]
    for perm in permutations((b'alpha',b'beta',b'gamma',b'delta')):
        names=[[p] for p in perm]+[[perm[0],perm[2]],[perm[1],perm[3]]]
        fixtures.extend([(names,[1,2,3,4,5,6]),(names,[2,4,6]),(names,[4,6])])
    for _ in range(40):
        n=rng.randint(8,35);alphabet=[f'k{i}'.encode() for i in range(rng.randint(1,12))]
        names=[[rng.choice(alphabet) for _ in range(rng.randrange(5))] for _ in range(n)]
        dates=sorted([n]+[rng.randrange(n+1) for _ in range(rng.randrange(6))]);fixtures.append((names,dates))
    with TemporaryDirectory() as tmp:
        for z,(labels,dates) in enumerate(fixtures):
            raw=[str(i).encode() for i in range(len(labels))];known=chronological(raw,labels,dates)
            target=Path(tmp)/str(z);stats=bulk.build(target,raw,dates,lambda block:[labels[int(v)] for v in block],sort_records=5,merge_fanin=2)
            D=stats.get('distinct_keys',0);F=stats.get('key_epoch_changes',0);L=stats.get('directory_forks',0)
            assert stats.get('parent_intervals',0)<=max(0,3*D-2)
            assert stats.get('timeline_messages',0)==F+L+stats.get('unchanged_child_seeds',0)
            assert stats.get('unchanged_child_seeds',0)<=max(0,D-1)
            with bulk.Reader(target) as reader:
                for e,upper in enumerate([0,*dates]):
                    state,_=reader.state(e);assert state.mapping==known[e];states+=1
                    for key in (b'alpha',b'absent',b'k1'):
                        for latest in (False,True):
                            stop=rng.randrange(upper+1);lo=rng.randrange(stop+1);hi=rng.randrange(lo,stop+1)
                            selected=[(i,raw[i]) for i in range(lo,hi) if key in labels[i]]
                            old=bulk.RawCut(reader,stop).subroot(0,stop) if stop else TreeHash.empty
                            ans=bulk.verify(state,stop,old,key,lo,hi,latest,reader.evidence(e,stop,key,lo,hi,latest))
                            assert ans==tuple(selected[-1:] if latest else selected);queries+=1
    return dict(histories=len(fixtures),old_native_roots=states,queries=queries,original_source_frames=source_frames())


def source_frames():
    import checkpoint_manifest as manifest
    from fork_checkpoint import EMPTY_CHAIN,append,source_journal
    from rank_page_cover import Directory
    P=SimpleNamespace(scope=sha256(b'private-synthetic-scope').digest(),bits=8,
                      policy=sha256(b'synthetic-name-lookup').digest(),initial_vm=EMPTY_CHAIN)
    trust=SimpleNamespace(parts=(None,None,2),raw_image=sha256(b'synthetic-image').digest(),rules=lambda:P)
    raws=[bytes([i]) for i in range(7)];names=[[b'z',b'a',b'a'],[],[b'z'],[b'az',b'aa'],[b'a'],[],[b'z']]
    dates=[1,2,3,6,7];chain=EMPTY_CHAIN;base=0;ledger=Directory(TreeHash,True)
    with TemporaryDirectory() as tmp:
        root=Path(tmp)/'cumulative';bulk.build(root,iter(raws),iter(dates),lambda rows:[names[x[0]] for x in rows],
                                             source=trust,sort_records=2,merge_fanin=2)
        with bulk.Reader(root) as source:
            for e,end in enumerate(dates,1):
                m,_=manifest.make(P.policy,base,raws[base:end],names[base:end])
                chain=append(chain,m.statement());state,_=source.state(e);ledger.append_leaf(binary.record(P,e,state,chain));base=end
                require(source.issuance(e)[2]==chain,'different historical original manifest')
            final=binary.Endpoint(len(dates),state,chain,ledger.root());initial=binary.genesis(P)
            want=b'BIclaim1'+bytes([2,P.bits])+P.scope+trust.raw_image+initial.wire()+final.wire()
            require(want==(root/'ordinary.journal').read_bytes() and source_journal(P.policy,base,len(dates),chain)==(root/'carry.journal').read_bytes(),
                    'different typed original source journals')
    return len(dates)


def input_rows(folder):
    with (folder/'input').open('rb') as f:
        while True:
            header=f.read(4)
            if not header:return
            require(len(header)==4,'truncated raw input');n,=bulk.SIZE.unpack(header);row=f.read(n);require(len(row)==n,'missing source body');yield row


def writer(case,folder):
    _,trust,_,wasm,driver,_=config(case);dates=caps.decode((folder/'dates').read_bytes())
    require(sha256(wasm.read_bytes()).digest()==trust.policy,'wrong original policy')
    t=perf_counter()
    with policy(driver,wasm,trust.policy) as project:
        summary=bulk.build(folder/'archive-native',input_rows(folder),dates,project,batch=256,sort_records=1024,merge_fanin=8,source=trust)
    summary.update(seconds=perf_counter()-t,process_maxrss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return summary


def trial(case,n):
    s=obtain(case,n);folder=ROOT/(case+str(n));folder.mkdir(parents=True,exist_ok=True)
    archive=folder/'archive-native'
    dates=[v.size for v in s.views['ordinary'][1:]]; (folder/'dates').write_bytes(caps.encode(dates))
    with (folder/'input').open('wb') as f:
        for row in s.raw:f.write(bulk.SIZE.pack(len(row))+row)
    if not archive.exists():
        p=subprocess.run([sys.executable,ENTRY,'writer',case,'--folder',folder],capture_output=True)
        if p.returncode:raise RuntimeError(p.stderr.decode())
        measured=json.loads(p.stdout);(folder/'writer-native.json').write_text(json.dumps(measured,indent=2)+'\n')
    else:measured=json.loads((folder/'writer-native.json').read_bytes())
    if n==49152:
        sig=signature.prove(s.trust.origin,s.signature,s.tree,n,s.notes);_,trust,_,wasm,driver,go=config(case)
        query=[[i,v.size,v.raw,b'bulk-hist-origin',0,0,False,v.mapping] for i,v in enumerate(s.views['ordinary'])]
        held={};t=perf_counter();_,work=genesis.read_rows(trust,'ordinary',dates,query,sig,s.raw,driver,wasm,go,observed_views=held,transport_batch=256)
        expected={i:bulk.State(*v) for i,v in held.items()};authority='explicitly replayed original source and official signature'
        origin_seconds=perf_counter()-t;stock_bytes=0;signed_size=work['external_signed_size']
        require((archive/'ordinary.journal').read_bytes()==s.ordinary.job()[1],'different full replayed issuance journal')
    else:
        t=perf_counter();stock=s.receipts['ordinary'].read_bytes();src=service.original_source('ordinary',s.trust,s.images['ordinary'],s.host,s.notes,caps.encode([stock,s.signature]))
        epochs=list(range(len(dates)+1));expected=issued.verify(src,epochs,s.catalogues['ordinary'].prove(epochs));authority='stock BIclaim1 and official raw signature'
        origin_seconds=perf_counter()-t;stock_bytes=len(stock);signed_size=src[2]
        carry=Path('tmp/large-original-source-2026-11-22')/case/str(n)/'published'/str(len(dates))/'source.receipt'
        require(verified_journal(s.host,s.trust.raw_image.hex(),carry)==(archive/'carry.journal').read_bytes(),'different stock WASM→normalized publication history')
        require(verified_journal(s.host,s.images['ordinary'],s.receipts['ordinary'])==(archive/'ordinary.journal').read_bytes(),
                'different complete stock native historical index statement')
    posts=defaultdict(list)
    for i,labels in enumerate(s.labels):
        for name in set(labels):posts[name].append(i)
    names=sorted(posts,key=lambda k:(-len(posts[k]),k));req=[]
    for e,state in expected.items():
        size=state.size
        for pin in sorted({size,max(0,size-5)}):
            for key in (names[0],names[-1],b'unregistered-bulk-original-test'):
                for latest in (False,True):
                    req.append((e,pin,s.tree.at(pin).root,key,max(0,pin-40),pin,latest))
        req.append((e,size,state.raw,names[0],0,size,False))
    total=maximum=payload_bytes=checks=0;peaks=defaultdict(int);output=sha256()
    with bulk.Reader(archive) as reader:
        for i,v in expected.items():require(reader.state(i)[0]==v,'bulk root differs from genuine matching original BI')
        for i in expected:require(caps.encode(reader.issuance(i))==caps.encode(s.ordinary.issuance(i)),'different original issuance opening')
        for e,pin,r,key,lo,hi,latest in req:
            reader.reads.clear();wire=reader.evidence(e,pin,key,lo,hi,latest)
            got=bulk.verify(expected[e],pin,r,key,lo,hi,latest,wire);indices=posts[key];a,b=bisect_left(indices,lo),bisect_left(indices,hi)
            want=indices[a:b];want=want[-1:] if latest else want
            require(got==tuple((i,s.raw[i]) for i in want),'incorrect original historical window')
            for kind,value in reader.reads.items():peaks[kind]=max(peaks[kind],value)
            total+=len(wire);maximum=max(maximum,len(wire));checks+=1;payload_bytes+=sum(len(v) for _,v in got);output.update(caps.encode(got))
        end=len(dates);st=expected[end];q=reader.evidence(end,n,names[0],0,n,False);parts=caps.decode(q)
        if parts[4]:
            parts[4][0]+=b'changed'
            try:bulk.verify(st,n,st.raw,names[0],0,n,False,caps.encode(parts))
            except ValueError:pass
            else:raise AssertionError('accepted a changed original body')
        bad=bulk.State(st.size,st.raw,bytes([st.mapping[0]^1])+st.mapping[1:])
        try:bulk.verify(bad,n,bad.raw,names[0],0,n,False,q)
        except ValueError:pass
        else:raise AssertionError('accepted an altered historical native root')
    wire_metrics=None
    if n!=49152:wire_metrics=detached(case,s,archive,folder)
    result=dict(source_authority=authority,source_receipt_bytes=stock_bytes,external_signed_size=signed_size,detached=wire_metrics,
                all_original_states=len(expected),source_authorization_seconds=origin_seconds,writer=measured,
                cold_queries=checks,complete_response_bytes=total,largest_one=maximum,returned_body_bytes=payload_bytes,
                observed_max_random_record_reads=dict(peaks),answer_sha256=output.hexdigest())
    (folder/'verified.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result),flush=True)


def detached(case,s,archive,folder):
    from check_extended_source_queries import questions,native,cold
    from check_shared_window_service import wanted
    qs=questions(s,'ordinary',False);expected=caps.encode([sha256(caps.encode(v)).digest() for v in wanted(s,qs)])
    seq=sorted({v[0] for v in qs})
    with bulk.Reader(archive) as reader:
        jobs=[reader.evidence(e,pin,key,lo,hi,last) for e,pin,h,key,lo,hi,last,m in qs]
        candidate=[b'BTcold01',s.receipts['ordinary'].read_bytes(),s.signature,[reader.issuance(i) for i in seq],jobs]
    source,method=best_transport(candidate);(folder/'cold').write_bytes(source);(folder/'request').write_bytes(caps.encode(qs))
    store,_,_,_,_,notes=config(case)
    with TemporaryDirectory() as temp:
        isolated=Path(temp)
        for asset in (store/'trust',store.parent/'final-binary_issuances.id',notes,HOST):
            dst=isolated/asset;dst.parent.mkdir(exist_ok=True,parents=True);dst.symlink_to(asset.resolve())
        (isolated/'input').mkdir()
        for name in ('cold','request'):(isolated/'input'/name).symlink_to((folder/name).resolve())
        result=subprocess.run([sys.executable,ENTRY,'read',case,'--folder','input'],cwd=isolated,capture_output=True)
        if result.returncode:raise RuntimeError(result.stderr.decode())
        require(result.stdout==expected,'detached native history and original returned records disagree')
    baseline,baseline_codec=best_transport(native(s,'ordinary',qs));reference=cold(s,'ordinary',qs,transport(baseline))
    require(caps.encode([sha256(caps.encode(v)).digest() for v in reference])==expected,'existing joint-proof comparator differs')
    return dict(cold_bytes=len(source),codec=method,requests=len(qs),held_epoch_count=len(seq),stock_receipt=len(candidate[1]),
                existing_joint_native_cold_bytes=len(baseline),existing_joint_codec=baseline_codec,
                output_sha256=sha256(expected).hexdigest())


def read_cold(case,folder):
    qs=caps.decode((folder/'request').read_bytes());tag,rec,sig,old,jobs=transport((folder/'cold').read_bytes())
    require(tag==b'BTcold01' and len(jobs)==len(qs),'invalid raw-backed native history response')
    store,trust,_,_,_,notes=config(case);image=(store.parent/'final-binary_issuances.id').read_text().strip()
    origin=service.original_source('ordinary',trust,image,HOST,notes,caps.encode([rec,sig]));states={}
    for proof in old:
        e=proof[0];require(e not in states,'duplicate native publication');states[e]=binary.at(origin,*proof)
    require(set(states)=={q[0] for q in qs},'different requested native time endpoints')
    answers=[]
    for (e,pin,h,key,lo,hi,last,mapping),packet in zip(qs,jobs,strict=True):
        require(states[e].mapping==mapping,'different client-held native mapping root')
        found=bulk.verify(states[e],pin,h,key,lo,hi,last,packet);answers.append(sha256(caps.encode(found)).digest())
    return caps.encode(answers)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('mode',choices=('tiny','writer','run','read'));p.add_argument('case',nargs='?',choices=('sabre','go'))
    p.add_argument('--n',type=int);p.add_argument('--folder',type=Path);a=p.parse_args()
    if a.mode=='tiny':print(json.dumps(tiny()))
    elif a.mode=='writer':print(json.dumps(writer(a.case,a.folder)))
    elif a.mode=='read':sys.stdout.buffer.write(read_cold(a.case,a.folder))
    else:trial(a.case,a.n)
