"""Verify immutable birth proofs and occurrence windows against original signed logs and ordinary map controls."""

import argparse
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path

from causal_graph_cells import Cut
from check_causal_graph_log import fixture, original, reject
from check_signed_projection import load, write
import checkpoint_manifest as manifest
from ct_cold_disclosure import TreeHash
from detached_graph_read import Trust
import external_prefix_caps as caps
from packed_digit_runs import require
import registered_rows as log
import registered_window as query
from rank_page_cover import Directory
from versioned_slot_log import SourceFrame


def geometric_control():
    p = fixture()[0]
    tree=Directory(TreeHash,True)
    raw=[bytes([i]) for i in range(5)]
    for row in raw: tree.append_leaf(TreeHash.leaf(row))
    a=log.Archive(p,tree,raw)
    for i,data in enumerate(raw):
        name=f'key-{i}'.encode()
        m,_=manifest.make(p.policy,i,[data],[(name,)],tree_catalogue=True)
        previous=a.states[-1].cut
        a.append(SourceFrame(previous.continuation,sha256(previous.continuation+data).digest(),m.statement()),[(name,)])
    source=(p,a.states[-1],None,None)
    result=[]
    for name,wanted in ((b'no-such-key',()),(b'key-0',((0,raw[0]),))):
        old=log.at(source,*a.issued(2))
        packet=query.query(a,2,2,name,0,2,False,nearest=True)
        body=caps.decode(packet)
        assert body[1]//4==2 and body[-1][0]==3
        request=[2,2,tree.at(2).root,name,0,2,False,old.root]
        assert query.read(source,a.roots[-1],old,request,packet)==wanted
        body[-1]=a.issued(1)
        reject(lambda:query.read(source,a.roots[-1],old,request,caps.encode(body)))
        result.append(len(packet))
    return result


def prepare(p,tree,raw,names,frames,ends,trust,graph=None,folder=None):
    a=log.Archive(p,tree,raw)
    snapshots=[[]]
    for frame,end in zip(frames,ends,strict=True):
        a.append(frame,names[a.states[-1].cut.size:end])
        snapshots.append([r.wire() for r in a.rows])
    source=(p,a.states[-1],None,None)
    latest=a.roots[-1]
    views=[a.issued(i) for i in range(len(a.states))]
    controls=[]
    for i, rows in enumerate(snapshots):
        view=log.at(source,*views[i])
        check=[]
        for j, wire in enumerate(rows):
            body=a.rows[j].wire()
            _,proof=a.store.open(j)
            old=query.historical(source,latest,view,j,body,proof)
            require(old.wire()==wire,'different original registered occurrence')
            check.append([j,body,proof,sha256(wire).digest()])
        controls.append(check)
    require(len(a.rows)==sum(len(set(group)) for group in names),'one occurrence per actual source key is required')
    if folder:
        for stop in range(1,len(a.states)):
            for first in sorted({0,stop-1}):
                wire,statement=a.job(trust,first,stop)
                (folder/f'{first}-{stop}.input').write_bytes(wire)
                (folder/f'{first}-{stop}.expected').write_bytes(statement)
        write(folder,'views',views)
        write(folder,'controls',controls)
    a.release_through(a.states[-1].index)
    if graph:
        cases,answers=load(graph,'requests'),load(graph,'answers')
        for s,v in zip(a.states,load(graph,'views'),strict=True):
            require(replace(Cut.parse(v[2]),rows=s.cut.rows)==s.cut,'different raw source or original calendar')
    else:
        cases,answers=[],[]
        keys=sorted({k for group in names for k in group})+[b'never-registered']
        for i,s in enumerate(a.states):
            for n in range(s.cut.size+1):
                for hi in sorted({n,n//2}):
                    for lo in sorted({0,hi//2,hi}):
                        for k in keys:
                            for latest_only in (False,True):
                                wanted=tuple((j,raw[j]) for j in range(lo,hi) if k in names[j])
                                answers.append(sha256(caps.encode(wanted[-1:] if latest_only else wanted)).digest())
                                cases.append([i,n,tree.at(n).root,k,lo,hi,latest_only,None])
    requests,packets=[],[]
    modes={}
    for req,e in zip(cases,answers,strict=True):
        i,size,_,name,lo,hi,latest_only,_=req
        new=[*req[:-1],a.states[i].root]
        wire=query.query(a,i,size,name,lo,hi,latest_only)
        answer=query.read(source,latest,log.at(source,*views[i]),new,wire)
        require(sha256(caps.encode(answer)).digest()==e,'different original raw answer')
        requests.append(new);packets.append(wire)
        mode=caps.decode(wire)[1]
        modes[mode]=modes.get(mode,0)+1
    if folder:
        write(folder,'requests',requests)
        write(folder,'packets',packets)
    return dict(cases=len(cases),occurrences=len(a.rows),registrations=len(a.first),roles=modes,
                old_cells=sum(map(len,controls)),packet_bytes=sum(map(len,packets)))


def check(a):
    d,graph=a.directory,a.graph
    trust=Trust(*load(graph,'trust'))
    source=log.verify_source(trust,a.registry_image.read_text().strip(),a.receipts,a.receipt_host,
                             load(graph,'signed-head'),a.sumdb)
    info=load(d,'views')
    views=[log.at(source,*v) for v in info]
    latest=tuple(info[-1][1:3])
    controls=load(d,'controls')
    for view,rows in zip(views,controls,strict=True):
        for j,body,path,e in rows:
            item=query.historical(source,latest,view,j,body,path)
            require(sha256(item.wire()).digest()==e,'different certified original occurrence')
    packets,requests,answers=load(d,'packets'),load(d,'requests'),load(graph,'answers')
    strict,current=load(graph/'ordinary','strict'),load(graph/'ordinary','current')
    totals=[0,0,0]
    returned=0
    rejected=set()
    for req,wire,e,old,now in zip(requests,packets,answers,strict,current,strict=True):
        view=views[req[0]]
        answer=query.read(source,latest,view,req,wire)
        require(sha256(caps.encode(answer)).digest()==e,'unmatched checked raw answer')
        returned+=len(answer)
        if req[4]<req[5]:
            for j,size in enumerate((len(wire),len(old),len(now))):
                totals[j]+=size
        bad=caps.decode(wire)
        mode=bad[1]%4
        if mode not in rejected:
            proof_at=-2 if bad[1]//4==2 else -1
            bad[proof_at]+=b'x'
            reject(lambda:query.read(source,latest,view,req,caps.encode(bad)))
            rejected.add(mode)
        if mode==query.TERMINAL_RANGE and len(bad[7])>=2 and 'short-prefix' not in rejected:
            bad=caps.decode(wire)
            bad[7]=bad[7][1:]
            reject(lambda:query.read(source,latest,view,req,caps.encode(bad)))
            rejected.add('short-prefix')
    return dict(cases=len(packets),returned=returned,packet_bytes=sum(map(len,packets)),
                ordinary_strict_bytes=sum(map(len,strict)),ordinary_current_bytes=sum(map(len,current)),
                nonvacuous_bytes=totals,old_occurrences=sum(map(len,controls)),signed_size=source[2],
                issued_sizes=[v.cut.size for v in views],receipt_bytes=sum(f.stat().st_size for f in a.receipts),
                mutation_checks=len(rejected))


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('action',choices=('prepare','check','fixture'))
    for name in ('directory','graph','corpus','verifier','wasm','reader','image','receipt-host','pause-host','sumdb','registry-image'):
        cli.add_argument('--'+name,type=Path)
    cli.add_argument('--receipts',type=Path,nargs='+')
    cli.add_argument('--prefix-receipt',type=Path)
    cli.add_argument('--paused',type=Path,nargs='+')
    cli.add_argument('--cuts',type=int,nargs='+')
    cli.add_argument('--ct-log',choices=('sabre','argon'))
    cli.add_argument('--bits',type=int,default=6)
    a=cli.parse_args()
    if a.action=='check':
        result=check(a)
    else:
        p,tree,raw,names,frames,ends,_=original(a) if a.corpus else fixture()
        trust=Trust(*load(a.graph,'trust')) if a.graph else Trust('local-fixture',p.policy,p.initial_vm,
                        sha256(b'original program').digest(),p.bits,'00'*32,('00'*32,'00'*32,0))
        require(trust.rules().scope==p.scope,'different original registration policy')
        if a.directory:a.directory.mkdir(exist_ok=True,parents=True)
        result=prepare(p,tree,raw,names,frames,ends,trust,a.graph,a.directory)
        if a.action=='fixture':
            result['intermediate_cover_bytes']=geometric_control()
    print(json.dumps(result))
