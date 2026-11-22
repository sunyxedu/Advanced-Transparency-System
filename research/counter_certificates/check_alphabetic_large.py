"""Rebuild true Go policy outputs and compare whole-key grafts with alternative native BI histories."""

import argparse
from bisect import bisect_left
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace

import alphabetic_source as service
from check_ct_certified_service import policy
import check_scaled_go_trace as controls
import checkpoint_manifest as manifest
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import nested_postings as hist
import rank_envelope_batch as joint
from rank_page_cover import Directory
from scaled_go_direct_source import CALENDAR,original
from scaled_go_rank_control import group_queries
import scaled_go_trace_service as truth_service
import shared_window_codec as transport
from shared_window_service import read_questions
import weighted_group_dictionary as keytree


def independent_graft(items,join):
    """Patricia split on assigned start addresses, independent of the streaming carry implementation."""
    starts=[]
    end=0
    for _,height in items:
        w=1<<height
        start=(end+w-1)&-w
        starts.append(start)
        end=start+w
    def visit(lo,hi):
        if hi-lo==1:
            return items[lo]
        high=starts[hi-1]
        bit=(starts[lo]^high).bit_length()-1
        split=bisect_left(starts,(high>>bit)<<bit,lo+1,hi)
        a,ha=visit(lo,split)
        b,hb=visit(split,hi)
        return join(a,b),max(ha,hb)+1
    return visit(0,len(items)) if items else (None,-1)


def audit_cuts(node,groups):
    """Only outer-node heights affect the difference; immutable group interiors cancel."""
    heights=Counter()
    def visit(n):
        if n.ref in groups:
            return (n.ref.count-1).bit_length()
        a,b=n.children
        h=max(visit(a),visit(b))+1
        heights[h]+=1
        return h
    visit(node)
    return heights


def source_oracle(trust,rows,labels,ends):
    facts={}
    leaves=[TreeHash.leaf(v) for v in rows[:ends[-1]]]
    for a,b in zip((0,*ends),ends):
        _,nodes=manifest.from_leaves(trust.policy,a,leaves[a:b],labels[a:b])
        for k,node in nodes:
            facts.setdefault(k,[]).append(node)
    directory=Directory(TreeHash,True)
    keys=[]
    for k,nodes in sorted(facts.items()):
        ref,h=independent_graft([(n.ref,(n.ref.count-1).bit_length()) for n in nodes],hist.join)
        leaf=service.entry(k,ref)
        directory.append_leaf(leaf)
        keys.append(((1,leaf),h))
    def branch(a,b):
        return a[0]+b[0],keytree.branch(a[0],a[1],b[0],b[1])
    combined,_=independent_graft(keys,branch)
    return facts,(directory.root(),combined[1] if combined else TreeHash.empty)


def run(source,workdir):
    workdir.mkdir(parents=True,exist_ok=True)
    rows,tree,labels,bank,views,positions,raw_summary=controls.build(source,save=False)
    trust,wasm,reader,_,signed_rows,_,_=original()
    assert signed_rows==rows
    observed=[]
    with policy(reader,wasm,trust.policy) as project:
        for i in range(0,len(rows),256):
            observed.extend(project(rows[i:i+256]))
    assert observed==[tuple(row) for row in labels]
    sets={key:read_questions(transport.decode((source/key/'request').read_bytes()))
          for key in ('certified-128-dense','previous-210','mixed-256','tip-single')}
    ends=[v.size for v in views.values()]
    stop=max(views)
    pricing={}
    metrics={}
    for cover in sorted({stop,*[bisect_left(ends,max(r[1] for r in q)) for q in sets.values()]}):
        namespace=SimpleNamespace(trust=trust,views={"ordinary":[views[i] for i in range(cover+1)]},raw=rows,labels=labels)
        archive=service.Publisher(namespace)
        groups,roots=source_oracle(trust,rows,observed,CALENDAR[:cover])
        assert roots==(archive.directory.root(),keytree.root(archive.weighted))
        actual_keys=Counter()
        for k,node in archive.roots.items():
            clocks,items=bank.versions[k]
            j=bisect_left(clocks,views[cover].size+1)-1
            native=items[j].history
            known={x.ref for x in groups[k]}
            a,b=audit_cuts(native,known),audit_cuts(node,known)
            excess=running=0
            for h in sorted(a.keys()|b.keys(),reverse=True):
                running+=a[h]-b[h]
                assert running>=0
                excess=max(excess,running)
            actual_keys[excess]+=1
        metrics[cover]=dict(size=archive.size,groups=sum(map(len,groups.values())),keys=len(archive.keys),
                            graft_joins=archive.graft_hashes,compared_native_perkey_worst_excess=actual_keys,
                            balanced_root=roots[0].hex(),alphabetic_root=roots[1].hex())
        for name,q in sets.items():
            if not (cover==stop or cover==bisect_left(ends,max(r[1] for r in q))):
                continue
            jobs,pins,norm=group_queries(views,cover,q)
            qs={route(k).to_bytes(32,'big'):rs for k,rs in jobs.items()}
            truth=tuple(truth_service.truth(positions,rows,q))
            gold=caps.decode((source/name/'golden').read_bytes())
            assert all(sha256(caps.encode(x)).digest()==y for x,y in zip(truth,gold,strict=True))
            data={}
            for weighted in (False,True):
                opening,body,stats=service.build_proof(tree.at(archive.size),rows,archive,qs,pins,joint.Tariff(),weighted)
                packet,variants=transport.encode([b"ASwarm02" if weighted else b"ASwarm01",cover,opening,body])
                tag,k,edge,program=transport.decode(packet)
                assert k==cover and (tag==b"ASwarm02")==weighted
                answer,spent=service.read_proof(archive.size,len(archive.keys),roots[weighted],qs,pins,edge,program,weighted)
                found=tuple(answer[route(k).to_bytes(32,'big'),n,lo,hi,last] for k,n,lo,hi,last in norm)
                assert found==truth and stats['cost']==spent['bytes']-spent['table_bytes']
                key='weighted' if weighted else 'balanced'
                data[key]=dict(warm_bytes=len(packet),directory=len(edge),native_history_hashes=spent['hashes'],
                               detached_output_count=sum(map(len,found)),remaining_wire_modes=variants)
                (workdir/f'{name}-{cover}-{key}.wire').write_bytes(packet)
            pricing.setdefault(name,{})[cover]=data
    out=dict(raw_source=raw_summary,actual_external_size=71661705,source_records=len(rows),
             application_held_sizes=[0,16,20,128],later_issuance_authority="experimentally replayed calendar",
             source_methods=["installed WASM","separately checked native realization"],indices=metrics,workloads=pricing)
    (workdir/'summary.json').write_text(json.dumps(out,sort_keys=True,indent=2)+'\n')
    return out


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('source',type=Path)
    p.add_argument('workdir',type=Path)
    args=p.parse_args()
    print(json.dumps(run(args.source,args.workdir),sort_keys=True))
