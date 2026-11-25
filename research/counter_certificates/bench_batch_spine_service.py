"""Price authenticated simultaneous publications and true historical windows on matched original sources."""

import argparse
from hashlib import sha256
import os
from pathlib import Path
from time import process_time

from backward_radix_frame import assignments
from backward_radix_frame_wire import pack as pack_hints,unpack as unpack_hints
from batch_spine_hashes import Head
import batch_spine_joint as joint
from batch_spine_service import Archive
import batch_spine_transition as bridge
import batch_spine_update_wire as compact
from bench_backward_radix_updates import records,wrap,unwrap
from check_matched_vindex_pages import save_report
from compare_backward_origin import answer_hash
from compare_backward_service import unpack,wire
from compare_backward_windows import eval_post,raw_read
from compare_backward_workload import AREA,compress
from external_prefix_caps import decode,encode
from packed_digit_runs import require


OUT=Path("tmp/batch-spine-service-2026-11-25")


def point_result(head,question,packet,raw_scope):
    name,e,n,rawroot,qs=question
    require(head.epoch==e and raw_scope==(n,rawroot) and len(set(q[0] for q in qs))==len(qs)
            and all(type(k) is bytes and 0<=lo<=hi<=n and type(last) is bool for k,lo,hi,last in qs),
            "different original requested size, root or literal query")
    (arm,material),common=unpack(packet)
    answers=raw_read(rawroot,n,qs,common)
    active=[(q,ans) for q,ans in zip(qs,answers,strict=True) if q[1]<q[2]]
    require(all(not ans for q,ans in zip(qs,answers,strict=True) if q[1]==q[2]),"nonempty empty window")
    if not active:
        require(arm=="empty" and material is None,"redundant index for empty public interval")
        return answers
    require(arm=="sp" and len(material)==3,"incorrect historical index format")
    mode,point,pages=material
    require(mode in (0,1),"unknown historical posting form")
    names=[q[0] for q,_ in active]
    derived={q[0]:eval_post(q,n,page,ans) for (q,ans),page in zip(active,pages,strict=True)}
    if mode:point=joint.posting_fields(point,names,derived)
    require(joint.read(head,names,point)==derived,"unlicensed source posting or nonmembership")
    return answers


def questions(case,writer,known,folder):
    f=AREA/case
    schedules=decode((f/'schedule').read_bytes())
    result=[]
    for i,q in enumerate(schedules):
        label,e,n,root,qs=q
        baseline=(f/'packets'/f'{i}.rd').read_bytes()
        (arm,m),common=unpack(baseline)
        raw_compressed,_=compress(common,major=len(encode(common))>200000)
        ns=[k for k,a,b,_ in qs if a<b]
        at=process_time()
        if ns:
            require(arm=='rd',"missing matched original posting proofs")
            pages=m[-1]
            point=joint.make(writer,e,ns)
            build=process_time()-at
            packet,codec=min((wire('sp',[mode,t,pages],common,raw_compressed) for mode,t in (
                (0,point),(1,joint.posting_fields(point,ns)))),key=lambda pair:len(pair[0]))
        else:
            require(arm=='empty',"noncanonical public empty interval")
            packet,codec=wire('empty',None,common,raw_compressed)
            build=process_time()-at
        head=writer.history.heads[e]
        at=process_time()
        actual=point_result(head,q,packet,(known[e-1][0],known[e-1][1]))
        cost=process_time()-at
        old={a:(f/'packets'/f'{i}.{a}').stat().st_size for a in ('rd','hyp','vi','fq','avl')}
        (folder/f'query-{i}').write_bytes(packet)
        result.append(dict(epoch=e,kind=label,complete_bytes=len(packet),stock=old,point_issue_cpu=build,
                           reader_cpu=cost,codec=codec,answer=answer_hash(actual)))
    return result


def run(case,role,core,use_compact=False,direct=False):
    os.sched_setaffinity(0,{core})
    folder=OUT/case/('direct' if direct else 'compact' if use_compact else '');folder.mkdir(parents=True,exist_ok=True)
    ends,frames,pins,source=records(case)
    archive=Archive()
    old=archive.history.heads[0]
    if role=='audit':
        proofs=decode((folder/'updates').read_bytes())
        heads=decode((folder/'heads').read_bytes())
    else:proofs=[];heads=[]
    start=0;details=[]
    for e,(end,src) in enumerate(zip(ends,frames,strict=True),1):
        groups={k:[p for p,_ in v] for k,v in src}
        at=process_time()
        if role=='issue':
            hints=archive.old_hints(groups)
            a=assignments(old.slots,start,end,groups,hints)
            changes={s:new for s,(_,new) in a.items()}
            w=bridge.make(archive.history,e-1,changes)
            if direct:w=compact.compact_transition(old,a,w)
            elif use_compact:w=compact.pack(old,a,w)
            packet=wrap(encode([pack_hints(groups,hints),w]))
            witness_cpu=process_time()-at
            at=process_time()
            new=archive.publish(end,groups)
            exec_cpu=process_time()-at
            heads.append([end,pins[e-1][1],new.wire()])
            proofs.append(packet)
            work=archive.history.work[-1]
        else:
            packet=proofs[e-1]
            h,w=decode(unwrap(packet))
            a=assignments(old.slots,start,end,groups,unpack_hints(groups,h))
            changes={s:new for s,(_,new) in a.items()}
            if direct:
                new=compact.apply_transition(old,a,w)
                work={}
            else:
                if use_compact:w=compact.unpack(old,a,w)
                new,preceding,work=bridge.verify(old,changes,w)
                require(all(preceding[s]==prior for s,(prior,_) in a.items()),"unlicensed genuine literal or posting state")
            require([end,pins[e-1][1],new.wire()]==heads[e-1],"bad native authorized issue head")
            exec_cpu=process_time()-at
            witness_cpu=0
        details.append(dict(bytes=len(packet),exec_cpu=exec_cpu,witness_cpu=witness_cpu,g=len(a),capacity=new.slots,work=work))
        old,start=new,end
    report=dict(case=case,source=source,role=role,core=core,roots=len(ends),details=details,
                update_bytes=sum(x['bytes'] for x in details),directory_cpu=sum(x['exec_cpu'] for x in details),
                old_witness_cpu=sum(x['witness_cpu'] for x in details),heads_sha256=sha256(encode(heads)).hexdigest())
    if role=='issue':
        (folder/'updates').write_bytes(encode(proofs));(folder/'heads').write_bytes(encode(heads))
        save_report(folder/'issue.json',report)
        report['questions']=questions(case,archive,pins,folder)
    else:
        schedule=decode((AREA/case/'schedule').read_bytes())
        import json
        originals=json.loads((AREA/case/'comparison.json').read_bytes())['prices']
        for i,q in enumerate(schedule):
            n,raw,fields=heads[q[1]-1]
            out=point_result(Head(*fields),q,(folder/f'query-{i}').read_bytes(),(n,raw))
            require(answer_hash(out)==originals[i]['answers_sha256'],"different direct original response")
        report['checked_queries']=len(schedule)
    save_report(folder/(role+'.json'),report)
    print(case,role,report['roots'],report['update_bytes'],report['directory_cpu'],report['old_witness_cpu'],flush=True)


if __name__=='__main__':
    c=argparse.ArgumentParser();c.add_argument('case');c.add_argument('role',choices=('issue','audit'))
    c.add_argument('--core',type=int,required=True);c.add_argument('--compact',action='store_true');c.add_argument('--direct',action='store_true')
    a=c.parse_args();run(a.case,a.role,a.core,a.compact,a.direct)
