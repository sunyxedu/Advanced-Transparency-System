"""Verify the sealed source cut catalogue against real RAW, BI and BG2 historical answers and the same cold controls."""

import argparse
from bisect import bisect_left
from collections import Counter
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
from struct import pack
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter
from types import SimpleNamespace

from check_ct_certified_service import policy
from check_derived_source_cut import unpack
from check_extended_source_queries import native as native_packet,questions
from check_extension_crossover import brotli_bytes
from check_shared_window_service import wanted
from check_source_cut_batch import CASES,_signed,build_guest,refuse,rows_from_bytes,run_command
from check_source_cut_suffix import native
from check_source_cut_transport import restore
from check_source_extension import pinned
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
from original_extension_indexes import build_case
from packed_digit_runs import require
from rank_page_cover import Directory
import rank_batch_service as binary
import rank_source_windows as windows
import shared_manifest_source as source
import shared_window_genesis as replay
import shared_window_genesis_head as head
import shared_window_service as issued
import source_cut_query_service as service


def images_for(base,root):
    def get(p):return p.read_text().strip()
    old=root/'horizon-projection-2026-11-21'
    return dict(cut=get(base/'source_cut_batch.id'),bridge=get(base/'source_cut_issuers.id'),
                ordinary=get(old/'final-binary_issuances.id'),grouped=get(old/'final-registered_rows.id'))


def issue(case,base,root):
    n,_=CASES[case];folder=base/case;where=folder/'bridge';where.mkdir(exist_ok=True,parents=True)
    _,_,host,_=pinned(case,root);images=images_for(base,root)
    child=folder/'child.receipt';cut_id=bytes.fromhex(images['cut']);journal=verified_journal(host,images['cut'],child)
    data=b'BNinput1'+cut_id+journal;expected=b'BNclaim1'+cut_id+journal
    parents=[child]
    for k in ('ordinary','grouped'):
        original=root/'large-original-source-2026-11-22'/case/str(n)/'indexes'/(k+'.receipt')
        parents.append(original);issuer=bytes.fromhex(images[k]);j=verified_journal(host,images[k],original)
        data+=issuer+pack('>I',len(j))+j;expected+=issuer+sha256(j).digest();(where/k).write_bytes(j)
    (where/'input').write_bytes(data);(where/'expected').write_bytes(expected)
    env=dict(os.environ,RISC0_SERVER_PATH=str((root/'ct-semantic-vm-2026-11-18/sdk/r0vm').resolve()))
    env.pop('RISC0_DEV_MODE',None)
    guest=base/'source_cut_issuers.bin'
    if not (where/'receipt').exists():
        pending=where/'receipt.next';begin=perf_counter()
        run_command(host,['prove',guest,where/'input',pending,'succinct',*parents],env,where/'prove.log')
        elapsed=perf_counter()-begin
        require(verified_journal(host,images['bridge'],pending)==expected,'wrong resolved native-source bridge')
        pending.replace(where/'receipt');(where/'prove-seconds').write_text(str(elapsed)+'\n')
    require(verified_journal(host,images['bridge'],where/'receipt')==expected,'stored original-to-native bridge failed')
    return dict(case=case,image=images['bridge'],inputs=len(data),approved_native_source_roles=list(images)[-2:],
                receipt_bytes=(where/'receipt').stat().st_size)


def workload(s,kind,cuts,many):
    registered='ordinary' if kind=='raw' else kind
    qs=questions(s,registered,many);calendar=[v.size for v in s.views['ordinary']]
    seen=Counter(k for names in s.labels for k in set(names))
    near={k for t in cuts for names in s.labels[max(0,t-12):t] for k in names}
    chosen=max(sorted(seen),key=seen.get) if many else min(near,key=lambda k:(seen[k],k))
    keys=(chosen,) if many else (chosen,b'unregistered-original-case-key')
    for t in cuts:
        e=bisect_left(calendar,t);_,_,aux=issued.release(registered,s.views[registered][e])
        for key in keys:
            q=[e,t,s.tree.at(t).root,key,0 if many else max(0,t-16),t,not many,aux]
            if q not in qs:qs.append(q)
    if many and s.trust.origin=='sum.golang.org':
        # A single module has at most two occurrences here. Include all emitted routes at
        # both a retrospectively certified cutoff and the genuine final issuance.
        for t in (max(v for v in cuts if v not in calendar),calendar[-1]):
            e=bisect_left(calendar,t);_,_,aux=issued.release(registered,s.views[registered][e])
            for key in sorted(seen):
                q=[e,t,s.tree.at(t).root,key,0,t,False,aux]
                if q not in qs:qs.append(q)
    return list(service.unregistered(qs)) if kind=='raw' else qs


def original(case,kind,qs,wire,images,root,backend,verifier):
    tag,blob,signature,body=unpack(wire)
    trust,_,host,notes=pinned(case,root)
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/'original';path.write_bytes(restore(blob))
        image=trust.raw_image.hex() if tag==b'BWcarry1' else images[kind]
        if backend=='groth16':
            out=Path(tmp)/'journal';subprocess.run([verifier,'verify',image,'groth16',path,out],capture_output=True,check=True)
            j=out.read_bytes()
        else:j=verified_journal(host,image,path)
    if tag==b'BWcarry1':
        require(len(j)==84 and j[:40]==b'CPCARRY1'+trust.policy,'different original raw mapper')
        n=int.from_bytes(j[40:48],'big');e=int.from_bytes(j[48:52],'big')
        def bound(stop,raw):
            require(stop==n,'different raw source length');return _signed(trust,n,raw,signature,notes)
        return tuple(windows._read(kind,source.Carry(trust,n,e,j[52:]),qs,body,bound)[0])
    require(tag==b'BWnative' and kind!='raw' and backend=='stark','wrong original directory role')
    issuer=native(kind,trust,images[kind],j,signature,notes)
    return tuple(binary.read(issuer,qs,body)[0] if kind=='ordinary' else issued.verify(kind,issuer,qs,body))


def raw_packet(s):
    n=len(s.raw);sig=head.prove(s.trust.origin,s.signature,s.tree,n,s.notes)
    standard,_=replay.pack(sig,s.raw,None)
    br=min((b'GRB'+bytes([i])+brotli_bytes(caps.encode([sig,replay.record_tape(s.raw,i),None]),compress=True)
            for i in range(3)),key=len)
    return min((standard,br),key=len)


def raw_answers(s,kind,qs,wire,calendar):
    decoded=(replay.TAG+wire[3:4]+brotli_bytes(wire[4:],compress=False)) if wire.startswith(b'GRB') else wire
    if kind!='raw':
        return tuple(replay.read(s.trust,kind,calendar,qs,decoded,s.reader,s.wasm,s.notes,transport_batch=256)[0])
    n=len(s.raw);sig,rows,wasm=replay.unpack(decoded,n);require(wasm is None,'unexpected raw mapper replacement')
    tree=Directory(TreeHash,True)
    for v in rows:tree.append_leaf(TreeHash.leaf(v))
    head.read(s.trust.origin,tree.at(n),sig,s.notes)
    for _,t,h,_,_,_,_,_ in qs:require(tree.at(t).root==h,'different original raw pin')
    labels=[];a=0
    with policy(s.reader,s.wasm,s.trust.policy) as mapper:
        for b in calendar:labels.extend(mapper(rows[a:b]));a=b
    return tuple(wanted(SimpleNamespace(raw=rows,labels=labels),qs))


def checked(wire,reader,expected):
    started=perf_counter();actual=reader(wire)
    require(tuple(actual)==expected,'historical raw results differ')
    return dict(bytes=len(wire),seconds=perf_counter()-started,sha256=sha256(wire).hexdigest())


def run(case,base,root):
    end,cuts=CASES[case];s=build_case(case,end,root=root);folder=base/case
    measures=folder/'complete-service';measures.mkdir(exist_ok=True)
    ids=images_for(base,root);rows=rows_from_bytes((folder/'rows').read_bytes());calendar=[v.size for v in s.views['ordinary'][1:]]
    sign=head.prove(s.trust.origin,s.signature,s.tree,end,s.notes,digest_only=True)
    raw=raw_packet(s);(measures/'replay.wire').write_bytes(raw)
    bridge=(folder/'bridge/receipt').read_bytes();child=(folder/'child.receipt').read_bytes()
    j=verified_journal(s.host,ids['bridge'],folder/'bridge/receipt')
    require(j==(folder/'bridge/expected').read_bytes(),'different registered-native bridge')
    overall={}
    for many in (False,True):
        label='dense' if many else 'sparse'
        qs={k:workload(s,k,cuts,many) for k in ('ordinary','grouped','raw')}
        wanted_raw=tuple(wanted(s,qs['raw']))
        for k in ('ordinary','grouped'):require(tuple(wanted(s,qs[k]))==wanted_raw,'different protected workloads')
        interiors=[n for n in cuts if n<end and n not in calendar]
        schedules={'all_retrospective':interiors,'last_retrospective':[max(interiors)],'parent_only':[]}
        groups={key:service.build(s,'raw',qs['raw'],rows,times) for key,times in schedules.items()}
        versions={}
        # All production and read paths use identical raw questions; only the two application-held roots differ.
        for kind in ('raw','ordinary','grouped'):
            queries=qs[kind];(measures/(kind+'-'+label+'.questions')).write_bytes(caps.encode(queries))
            def source_read(w):return service.receive(s.trust,ids,s.host,s.notes,kind,queries,w)
            variants={}
            for key,shared in groups.items():
                content=list(shared)
                if kind!='raw':content[3]=s.catalogues[kind].prove(sorted({q[0] for q in queries}))
                prior=b'' if kind=='raw' else (folder/'bridge'/kind).read_bytes()
                use=child if kind=='raw' else bridge
                packet=service.transported([b'BNquery1',use,sign,prior,content])
                variants[key]=checked(packet,source_read,wanted_raw)
                variants[key].update(opened_cut_rows=len(content[0]),native_issuance_bytes=len(content[3]),
                                     disclosed_native_journal_bytes=len(prior),covered_groups=[v[0] for v in content[4]],
                                     literal_query_evidence_bytes=len(caps.encode(content)))
                (measures/(kind+'-'+label+'-'+key+'.wire')).write_bytes(packet)
                if key=='last_retrospective':
                    wrong=deepcopy([list(q) for q in queries]);wrong[-1][2]=bytes(32)
                    refuse(lambda:service.receive(s.trust,ids,s.host,s.notes,kind,wrong,packet))
                    if kind!='raw':
                        wrong=deepcopy([list(q) for q in queries]);wrong[-1][7]=bytes(32)
                        refuse(lambda:service.receive(s.trust,ids,s.host,s.notes,kind,wrong,packet))
                        fields=unpack(packet);fields[3]=(folder/'bridge'/('grouped' if kind=='ordinary' else 'ordinary')).read_bytes()
                        refuse(lambda:service.receive(s.trust,ids,s.host,s.notes,kind,queries,service.transported(fields)))
            source_body,_=windows.build(s,queries,frame_ids=(service.frame_ids(s,queries,end) if kind=='raw' else None))
            for backend,file in [('stark','parent'),('groth16','parent.groth16')]:
                wire=service.transported([b'BWcarry1',(folder/file).read_bytes(),sign,source_body])
                variants['original_carry_'+backend]=checked(wire,lambda w:original(case,kind,queries,w,ids,root,backend,base/'receipt-backends'),wanted_raw)
                (measures/(kind+'-'+label+'-original-'+backend+'.wire')).write_bytes(wire)
            if kind!='raw':
                _,cert,_,native_body=native_packet(s,kind,queries)
                wire=service.transported([b'BWnative',cert,sign,native_body])
                variants['native_directory_stark']=checked(wire,lambda w:original(case,kind,queries,w,ids,root,'stark',base/'receipt-backends'),wanted_raw)
                (measures/(kind+'-'+label+'-native-directory.wire')).write_bytes(wire)
            variants['direct_signed_replay']=checked(raw,lambda w:raw_answers(s,kind,queries,w,calendar),wanted_raw)
            versions[kind]=dict(queries=len(queries),distinct_raw_pins=len({q[1] for q in queries}),
                               distinct_native_issuance_pins=(0 if kind=='raw' else len({q[0] for q in queries})),checked=variants)
        overall[label]=dict(returned_occurrences=sum(map(len,wanted_raw)),distinct_returned_records=len({i for hits in wanted_raw for i,_ in hits}),
                            distinct_returned_bytes=sum(map(len,dict(v for hits in wanted_raw for v in hits).values())),roles=versions)
    return dict(case=case,calendar=calendar,retrospective_cuts=cuts,original_signed_size=s.sources['ordinary'][2],
                bridge_image=ids['bridge'],bridge_receipt_bytes=len(bridge),bridge_receipt_sha256=sha256(bridge).hexdigest(),
                native_guest=(folder/'bridge/prove.log').read_text().strip(),prove_seconds=(folder/'bridge/prove-seconds').read_text().strip(),
                same_outputs_across_roles_controls=True,cohorts=overall)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',nargs='?',choices=CASES)
    p.add_argument('--root',type=Path,default=Path('tmp'));p.add_argument('--base',type=Path,default=Path('tmp/batch-source-cut-2026-11-22'))
    p.add_argument('--build',metavar='GIT_REVISION');p.add_argument('--issue',action='store_true')
    p.add_argument('--read',type=Path);p.add_argument('--questions',type=Path);p.add_argument('--kind',choices=('raw','ordinary','grouped'))
    a=p.parse_args()
    if a.build:result=build_guest(a.base,a.root,a.build,name='source_cut_issuers')
    elif a.issue:result=issue(a.case,a.base,a.root)
    elif a.read:
        trust,_,host,notes=pinned(a.case,a.root);qs=caps.decode(a.questions.read_bytes())
        out=service.receive(trust,images_for(a.base,a.root),host,notes,a.kind,qs,a.read.read_bytes())
        result=dict(queries=len(out),occurrences=sum(map(len,out)),answer_sha256=sha256(caps.encode(out)).hexdigest())
    else:result=run(a.case,a.base,a.root)
    print(json.dumps(result,sort_keys=True))
