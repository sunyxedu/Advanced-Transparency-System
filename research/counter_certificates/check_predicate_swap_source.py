"""Test old-signed-root preserving and prospectively licensed native interchange, without a new proof program."""

import argparse
from bisect import bisect_right
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_causal_cochange_origin import HOST,go_link,public
from check_certified_mixed_name_source import earlier
from check_extended_source_queries import questions,native,cold
from check_shared_window_service import wanted
from ct_balance_log import route
from detached_graph_read import Trust
import external_prefix_caps as caps
from feature_patricia_archive import Tests
from multihead_repair_receiver import best_transport,transport
import named_patricia_source as original_windows
from original_extension_indexes import build_case
from packed_digit_runs import require
from predicate_swap_certificate import verify
import predicate_swap_prover as create
import predicate_swap_joint as junction
import predicate_swap_source as service
from rfc_catalog_query import consistency_path
import shared_manifest_source as carry


AREA=Path('tmp/predicate-swap-2026-11-23');ENTRY=Path(__file__).resolve()


def isolated(action,values,links):
    with TemporaryDirectory() as tmp:
        d=Path(tmp)
        for name,v in values.items():(d/name).write_bytes(v)
        for name,path in links.items():(d/name).symlink_to(path.resolve())
        p=subprocess.run([sys.executable,ENTRY,'receiver',action],cwd=d,capture_output=True)
        require(p.returncode==0,p.stderr.decode(errors='replace'));return caps.decode(p.stdout)


def reader(role):
    read=lambda n:Path(n).read_bytes()
    if role=='joint':
        license=read('license');require(sha256(license).digest()==read('pin'),'different held native root')
        return sha256(caps.encode(junction.read(license,caps.decode(read('questions')),transport(read('answer'))))).digest()
    if role=='query':
        found=service.query(read('license'),read('pin'),caps.decode(read('questions')),transport(read('answer')))
        return sha256(caps.encode(found)).digest()
    trust=Trust(*caps.decode(read('trust')));host=Path('host').resolve();notes=Path('go-note').resolve()
    if role=='ordinary':
        ans=service.ordinary(trust,host,notes,Path('BI.id').read_text().strip(),read('pin'),read('early'),caps.decode(read('questions')),caps.encode(transport(read('message'))))
        return sha256(caps.encode(ans)).digest()
    if role.endswith('-complete') or role.endswith('-joined'):
        mode=role.split('-')[0];auth,questions=transport(read('message'))
        license,_=service.attach(trust,host,notes,Path('BI.id').read_text().strip(),read('pin'),read('early'),caps.encode(auth),mode=mode)
        queries=caps.decode(read('questions'))
        result=junction.read(license,queries,questions) if role.endswith('-joined') else service.query(license,sha256(license).digest(),queries,questions)
        return sha256(caps.encode(result)).digest()
    if role=='train':return service.begin(trust,host,notes,*caps.decode(read('size')),caps.encode(transport(read('message'))))
    return service.attach(trust,host,notes,Path('BI.id').read_text().strip(),read('pin'),read('early'),caps.encode(transport(read('message'))),mode=role)


class DiskLike:
    def __init__(self,t,tree):self.t,self.tree=t,tree
    def proof(self,epoch,name):return create.point(self.t,self.tree,name)


def run(case,size):
    out=AREA/(case+str(size));out.mkdir(exist_ok=True,parents=True)
    trust,frames,_,signed,rec=earlier(case,size);graph,_,_,_,notes=public(case)
    base={'trust':(graph/'trust').read_bytes()};tools={'host':HOST,'go-note':notes};early=len(frames)
    old=[service.TAG,rec.read_bytes(),signed,carry.encode(frames)];initial,codec=best_transport(old)
    saved=isolated('train',dict(base,message=initial,size=caps.encode([early,size])),tools);seed=caps.decode(saved)
    selected=seed[-1];pin=sha256(saved).digest();(out/'early').write_bytes(saved)
    # The earlier receiver has returned its fixed prefix and occupancy before later semantic data or signature exist in its process.
    end=144 if case=='go' else 464;s=build_case(case,end);last=s.sources['ordinary'][1];count=last.index
    old_n,old_h=seed[-3:-1];op=[] if (old_n,old_h)==s.sources['ordinary'][2:] else go_link(Path('tmp/causal-cochange-origin-2026-11-23/go20'),'operator-extension',s.signature[0],old_n,old_h,False)
    paths=[op,list(consistency_path(s.ordinary.directory.at(count),early)),list(consistency_path(s.tree.at(end),size))]
    catalogue=s.catalogues['ordinary'].prove(list(range(count+1)));native_id=s.images['ordinary']
    tools['BI.id']=graph.parent/'final-binary_issuances.id';queries=[*questions(s,'ordinary',False),*questions(s,'ordinary',True)]
    truth=sha256(caps.encode(wanted(s,queries))).digest();tests=Tests(service.B)
    summary=dict(training_size=size,source_at_early=rec.as_posix(),earlier_source_sha256=sha256(rec.read_bytes()).hexdigest(),
                 early_size_wire=len(initial),old_retained_bytes=len(saved),chosen=selected,compact_plan_bytes=len(caps.encode(selected)),
                 native_source_sha256=sha256(s.receipts['ordinary'].read_bytes()).hexdigest(),terminal=end,modes={})
    base_response=native(s,'ordinary',queries);assert sha256(caps.encode(cold(s,'ordinary',queries,base_response))).digest()==truth
    for mode in ('causal','retro'):
        root_nodes=[create.original(tests,n) for n in s.ordinary.native];stages=[];new_children=list(root_nodes);specs=[]
        for e in range(early+1 if mode=='causal' else 1,count+1):
            root=root_nodes[e];old_root=root.digest
            plan=selected if mode=='causal' else service.choose([leaf.key for leaf in create.leaves(root)])
            if plan is None:at,prefix=0,0
            else:at,prefix,_=plan
            region=at,prefix<<(256-at);direction=create.by_hash_prefix(tests,root,*region);p,q=service.B+at,service.B+at+1
            w,v,_=create.build(tests,root,direction,p,q,original_root=old_root)
            direct,_,_=create.build(tests,root,direction,p,q)
            if mode=='causal':
                args=dict(region=region,prior_mask=selected[2]);wire,v,_=create.build(tests,root,direction,p,q,original_root=old_root,**args);specs.append(wire)
            else:args={};wire=w;specs.append([p,q,wire])
            direct_state=verify(tests,old_root,p,q,direct,exact=True)
            checked=verify(tests,old_root,p,q,wire,exact=True,original_root=old_root,**args)
            assert checked.root==direct_state.root==v.digest
            stages.append(dict(raw=s.views['ordinary'][e].size,chosen=plan,observed_occupancy_mask=checked.distribution,selected_wire=len(wire),direct_all_leaves=len(direct),
                               canonical_anchor_wire=len(w),wire_sha256=sha256(wire).hexdigest(),**checked.work));new_children[e]=v
        envelope=[b'PSgrow01',s.receipts['ordinary'].read_bytes(),s.signature,paths,catalogue,specs];published,method=best_transport(envelope)
        cfg=dict(base,message=published,pin=pin,early=saved);license,stats=isolated(mode,cfg,tools)
        demand=[]
        for e,n,h,k,lo,hi,latest,expected in queries:
            state=s.views['ordinary'][e];times,versions=s.ordinary.versions.get(route(k),((),()));j=bisect_right(times,state.size)-1
            part=versions[j] if j>=0 else None
            demand.append(original_windows.response(DiskLike(tests,new_children[e]),e,(k,n,h,lo,hi,latest),part,s.tree.at(state.size),s.raw))
        messages,code=best_transport(demand);payload=dict(license=license,pin=sha256(license).digest(),answer=messages,questions=caps.encode(queries))
        assert isolated('query',payload,{})==truth
        joined,joined_codec=best_transport([envelope,demand])
        assert isolated(mode+'-complete',dict(base,message=joined,pin=pin,early=saved,questions=caps.encode(queries)),tools)==truth
        joint=junction.build(tests,new_children[-1],s,queries,base_response[3]);joint_wire,jcodec=best_transport(joint)
        assert isolated('joint',dict(payload,answer=joint_wire),{})==truth
        wrong_joint=[joint[0]+b'!',joint[1]]
        try:junction.read(license,queries,wrong_joint)
        except ValueError:pass
        else:raise AssertionError('accepted a modified shared decision-directory proof')
        joint_cold,combined_codec=best_transport([envelope,joint]);joint_cfg=dict(base,message=joint_cold,pin=pin,early=saved,questions=caps.encode(queries))
        assert isolated(mode+'-joined',joint_cfg,tools)==truth
        no_swaps,_=best_transport(envelope[:-1]+[[]]);
        more=dict(wrong_shared_directory_rejected=True,shared_query_bytes=len(joint_wire),shared_query_codec=jcodec,combined_shared_transition_query=len(joint_cold),shared_combined_codec=combined_codec,
                  combined_transition_and_query=len(joined),combined_codec=joined_codec,exact_same_origin_without_swaps=len(no_swaps),transition_pub_bytes=len(published),transition_pub_codec=method,byte_witness_sum=sum(z['selected_wire'] for z in stages),
                  rooted_cut_licence_bytes=len(license),per_stage=stages,queries=len(queries),returned=sum(map(len,wanted(s,queries))),
                  query_wire=len(messages),query_codec=code,original_answer_sha256=truth.hex(),work=stats)
        wrong=[list(x) for x in queries];wrong[-1][-1]=bytes(32)
        try:isolated('query',dict(payload,questions=caps.encode(wrong)),{})
        except ValueError:more['wrong_client_native_root_rejected']=True
        else:raise AssertionError('accepted changed requested original root')
        if mode=='causal':
            tampered=list(selected);tampered[2]=0;changed=list(seed);changed[-1]=tampered
            try:service.attach(trust,HOST,notes,native_id,pin,caps.encode(changed),caps.encode(envelope),mode=mode)
            except ValueError:more['unlicensed_prior_decision_rejected']=True
            else:raise AssertionError('accepted replaced early decision')
        summary['modes'][mode]=more
    robust,robust_codec=best_transport([b'PSplain1',base_response[1],base_response[2],paths,base_response[3]])
    assert isolated('ordinary',dict(base,message=robust,pin=pin,early=saved,questions=caps.encode(queries)),tools)==truth
    summary.update(matched_direct_earlier_and_later_native=len(robust),matched_codec=robust_codec)
    summary['standalone_strong_original_joint_query']=len(best_transport(base_response)[0]);(out/'verified.json').write_text(json.dumps(summary,indent=2)+'\n')
    print(case,size,selected,{k:(v['byte_witness_sum'],v['transition_pub_bytes'],v['query_wire']) for k,v in summary['modes'].items()},flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action');p.add_argument('case_or_role');p.add_argument('size',type=int,nargs='?');a=p.parse_args()
    if a.action=='receiver':sys.stdout.buffer.write(caps.encode(reader(a.case_or_role)))
    else:run(a.case_or_role,a.size)
