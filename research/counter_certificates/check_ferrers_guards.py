"""Compare signed moment/cell certification with direct native enumeration on the same original historical requests."""

from collections import Counter
from hashlib import sha256
from pathlib import Path
import argparse
import json
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_causal_cochange_origin import HOST,public
from check_extended_source_queries import questions,native,cold
from check_original_anchor_source import actual
from check_shared_window_service import wanted
from detached_graph_read import Trust,signed_link
import external_prefix_caps as caps
import ferrers_native_guards as guards
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require
import margin_source
import shared_manifest_source as carry


HERE=Path(__file__).resolve()
AREA=Path('tmp/ferrers-profile-2026-11-23')
MODES=('native','native-margin','last-row','ferrers','residual')


def hash_data(data):
    return sha256(caps.encode(data)).digest()


def isolated(trust,notes,requests,packet):
    with TemporaryDirectory() as td:
        d=Path(td)
        (d/'trust').write_bytes(trust);(d/'questions').write_bytes(caps.encode(requests));(d/'packet').write_bytes(packet)
        (d/'host').symlink_to(HOST.resolve());(d/'notes').symlink_to(notes.resolve())
        child=subprocess.run([sys.executable,HERE,'child'],cwd=d,capture_output=True)
        require(child.returncode==0,child.stderr.decode(errors='replace'))
        return child.stdout


def check_rejection(operation,label):
    try:
        operation()
    except ValueError:
        return
    raise AssertionError('accepted '+label)


def replay(case,n,width):
    from check_named_prefix_patricia import inputs,calendar
    import checkpoint_manifest as manifests
    _,labels,leaves,signed,trust,_=inputs(case,n)
    stats={m:Counter() for m in ('native','last-row','ferrers','residual')};steps={m:[] for m in stats};neg=set();base=0
    omitted_row_checked=False
    for end in calendar(case,n,width):
        local=labels[base:end];frame,groups=manifests.from_leaves(trust.policy,base,leaves[base:end],local)
        keys=sorted({k for names in local for k in names});rows={k:[] for k in keys}
        for t,names in enumerate(local):
            for k in set(names):rows[k].append(t)
        rows=[tuple(rows[k]) for k in keys]
        for kind in stats:
            step,cost=guards.make_frame(frame,[node for _,node in groups],rows,kind)
            block,fan=guards.read_frame(frame,kind,step)
            require(all(block.row(i,0,end-base)==row for i,row in enumerate(rows)),'changed original labels after native proof')
            if fan is not None:require(fan==[len(set(names)) for names in local],'different replayed true fanout')
            if kind=='last-row' and step and not omitted_row_checked:
                i=[j for j,v in enumerate(guards.compulsory(frame)[0]) if v][step[0]]
                row=list(rows[i]);old=row[1];replacement=next(p for p in range(row[0]+1,row[-1]) if p not in row)
                row[1]=replacement;row.sort()
                wrong=[step[0],guards.profile.posting([row],frame.count,bounds=True),step[2]]
                _,changed=guards.read_frame(frame,kind,wrong)
                require(changed!=fan and changed[old]+1==fan[old] and changed[replacement]-1==fan[replacement],
                        'false inferred original row retained the authentic source fanout')
                omitted_row_checked=True
            if kind not in neg and cost['guard_bytes']:
                whole=step if kind=='native' else step[2]
                wrong=whole[:-1]+bytes([whole[-1]^1])
                bad=wrong if kind=='native' else [step[0],step[1],wrong]
                check_rejection(lambda:guards.read_frame(frame,kind,bad),'changed native fork in original signed-record history');neg.add(kind)
            stats[kind].update(cost);steps[kind].append(step)
        base=end
    report={k:dict(stats[k],fields_compressed_bytes=len(best_transport(steps[k])[0]),bad_proof_rejected=k in neg) for k in stats}
    out=dict(case=case,raw_size=n,operator_size=signed.signed_size,width=width,source='signature and complete local mapper replay',
             false_omitted_row_changed_authenticated_fanout=omitted_row_checked,
             modes=report)
    dest=AREA/(case+str(n))/('replay-guards-'+str(width)+'.json')
    dest.parent.mkdir(parents=True,exist_ok=True);dest.write_text(json.dumps(out,indent=2)+'\n')
    print(case,n,report,flush=True)


def verify(case,n):
    s,epochs,original,signed=actual(case,n)
    graph,trust,_,_,notes=public(case);config=(graph/'trust').read_bytes()
    ms=carry.from_binary_job(trust,s.ordinary.job()[0]);require(len(ms)==epochs,'original calendar mismatch')
    source_wire=carry.encode(ms);sets={'sparse':questions(s,'ordinary',False),'dense':questions(s,'ordinary',True)}
    sets['joint']=sets['sparse']+sets['dense'];report={};expected={};baseline={}
    for key,requests in sets.items():
        truth=wanted(s,requests);expected[key]=hash_data(truth)
        piece=native(s,'ordinary',requests)
        require(hash_data(cold(s,'ordinary',requests,piece))==expected[key],'different genuine native BI responses')
        baseline[key]=dict(requests=len(requests),returned=sum(map(len,truth)),cold=len(best_transport(piece)[0]),
                           answer_sha256=expected[key].hex())
    for mode in MODES:
        stats=Counter();steps=[]
        for i,m in enumerate(ms):
            _,groups=carry.stored_frame(s,i,m.base,m.base+m.count,rows=True)
            pairs=[(k,node.ref) for k,node in groups]
            require(tuple(pairs)==m.rows,'different original posting group roots')
            local=s.labels[m.base:m.base+m.count];keys=sorted({k for names in local for k in names});rows={k:[] for k in keys}
            for t,names in enumerate(local):
                for k in set(names):rows[k].append(t)
            step,cost=guards.make_frame(m,[node for k,node in groups],[tuple(rows[k]) for k in keys],mode)
            steps.append(step);stats.update(cost)
        proof=original if mode=='native' else margin_source.AREA/(case+str(n))/'receipt'
        entry=[b'FEguard1',mode,proof.read_bytes(),signed,source_wire,steps]
        before,transport_mode=best_transport(entry)
        h,frames=guards.open_source(trust,HOST,notes,entry)
        require(tuple(h.views)==tuple(s.views['ordinary']),'different actual BI history from enrolled source')
        result={}
        for key,requests in sets.items():
            packet=guards.make_answer(h,frames,requests,s.tree,s.raw)
            require(hash_data(guards.read_answer(h,frames,requests,packet))==expected[key],'original historical response changed')
            whole,compression=best_transport([entry,packet])
            require(isolated(config,notes,requests,whole)==expected[key],'detached original-history receiver mismatch')
            warm,method=best_transport(packet)
            result[key]=dict(cold=len(whole),transport=compression,warm=len(warm),warm_transport=method,
                             query_raw_frontier_bytes=len(packet[2]),returned_unique=len(packet[1]))
        if mode in ('ferrers','residual'):
            bad=caps.decode(caps.encode(entry))
            next(x for x in bad[-1] if x)[2]+=b'x'
            check_rejection(lambda:guards.open_source(trust,HOST,notes,bad),'trailing native proof terms')
            bad=caps.decode(caps.encode(entry))
            which=next((v for v in bad[-1] if v[2]),None)
            if which is not None:
                which[2]=which[2][:-1]+bytes([which[2][-1]^1])
                check_rejection(lambda:guards.open_source(trust,HOST,notes,bad),'falsified authenticated sign')
            bad=caps.decode(caps.encode(entry));first=bad[-1][0]
            from ferrers_profile import decode_fanout,encode_fanout
            real=decode_fanout(ms[0].count,len(ms[0].rows),first[0])
            if real and len(ms[0].rows):
                real[0]=(real[0]+1)%(len(ms[0].rows)+1);first[0]=encode_fanout(real)
                check_rejection(lambda:guards.open_source(trust,HOST,notes,bad),'different actual fanout')
        requests=sets['joint']
        if requests:
            wrong=[list(q) for q in requests];wrong[0][-1]=bytes(32)
            check_rejection(lambda:guards.read_answer(h,frames,wrong,guards.make_answer(h,frames,requests,s.tree,s.raw)),'different original query root')
        report[mode]=dict(native_scopes=dict(stats),registration=len(before),registration_transport=transport_mode,
                          seal_bytes=proof.stat().st_size,seal_sha256=sha256(proof.read_bytes()).hexdigest(),
                          stored_normalized_frames_bytes=len(source_wire),transported_frame_changes_bytes=len(best_transport(steps)[0]),reads=result)
    operator_size,_=signed_link(trust.origin,signed,s.views['ordinary'][-1],notes)
    output=dict(case=case,raw_size=n,operator_size=operator_size,original_epochs=epochs,direct_BI=baseline,verified_sources=report)
    dest=AREA/(case+str(n))/'signed-guards.json';dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(output,indent=2,default=lambda x:x.hex())+'\n')
    print(case,n,[(k,report[k]['native_scopes'],report[k]['reads']['joint']['cold']) for k in MODES],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int,nargs='?')
    p.add_argument('--replay',type=int,metavar='FRAME_WIDTH');a=p.parse_args()
    if a.case=='child':
        trust=Trust(*caps.decode(Path('trust').read_bytes()));source,answer=transport(Path('packet').read_bytes())
        h,frames=guards.open_source(trust,Path('host').resolve(),Path('notes').resolve(),source)
        sys.stdout.buffer.write(hash_data(guards.read_answer(h,frames,caps.decode(Path('questions').read_bytes()),answer)))
    elif a.replay is None:
        verify(a.case,a.n)
    else:
        replay(a.case,a.n,a.replay)
