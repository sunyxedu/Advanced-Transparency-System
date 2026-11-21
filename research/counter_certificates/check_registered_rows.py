"""Verify immutable birth proofs and occurrence windows against original signed logs and ordinary map controls."""

import argparse
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path

from causal_graph_cells import Cut
from checkpoint_buffer import compact_ref
from check_causal_graph_log import fixture, original, reject
from check_signed_projection import load, write
import checkpoint_manifest as manifest
from ct_cold_disclosure import TreeHash
from detached_graph_read import Trust
import external_prefix_caps as caps
from packed_digit_runs import require
import registered_rows as log
import registered_window as query
import group_boundary_log as groups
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


def overlapping_group_control():
    p=fixture()[0]
    key=b'target-group'
    raw=[f'original-{i}'.encode() for i in range(16)]
    names=[(key,) if i in (1,4,9,12) else () for i in range(len(raw))]
    tree=Directory(TreeHash,True)
    for x in raw:tree.append_leaf(TreeHash.leaf(x))
    a=groups.Archive(p,tree,raw)
    lo=0
    for end in (10,16):
        m,handles=manifest.make(p.policy,lo,raw[lo:end],names[lo:end],tree_catalogue=True)
        frame=SourceFrame(a.states[-1].cut.continuation,sha256(m.statement()).digest(),m.statement())
        a.ingest(frame,m,handles)
        lo=end
    source=(p,a.states[-1],None,None)
    roots=a.roots[-1]
    view=log.at(source,*a.issued(2))
    req=[2,16,tree.at(16).root,key,5,10,False,view.root]
    genuine=groups.query(a,2,16,key,5,10,False)
    assert groups.read(source,roots,view,req,genuine)==((9,raw[9]),)
    def unit(k,pos):
        return a.group_nodes[k,pos].ref.encode()
    native=query.query(a,2,16,key,5,10,False,payload=unit)
    assert query.read(source,roots,view,req,native)==()
    outer=caps.decode(native)
    assert outer[1]%4==query.SUCCESSOR and not outer[7] and outer[6][0]==1
    old=next(iter(a.group_nodes.values())).ref
    outer[6][1]=None
    outer[7]=None
    reject(lambda:groups.read(source,roots,view,req,caps.encode([b'BGquery1',outer,[],compact_ref(old)])))
    plausible=replace(old,last=4)
    reject(lambda:groups.read(source,roots,view,req,caps.encode([b'BGquery1',outer,[],compact_ref(plausible)])))
    req[5]=6
    assert groups.read(source,roots,view,req,groups.query(a,2,16,key,5,6,False))==()
    return True


def prepare(p,tree,raw,names,frames,ends,trust,graph=None,folder=None,*,grouped=False,joint_births=False,reuse_queries=None):
    engine=groups if grouped else query
    a=(groups.Archive if grouped else log.Archive)(p,tree,raw,joint_births=joint_births)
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
    incidences=sum(len(set(group)) for group in names)
    represented=sum(v.ref.count for v in a.group_nodes.values()) if grouped else len(a.rows)
    require(represented==incidences,'different number of underlying original occurrences')
    if folder:
        for stop in range(1,len(a.states)):
            for first in sorted({0,stop-1}):
                wire,statement=a.job(trust,first,stop)
                (folder/f'{first}-{stop}.input').write_bytes(wire)
                (folder/f'{first}-{stop}.expected').write_bytes(statement)
        write(folder,'views',views)
        write(folder,'controls',controls)
    a.release_through(a.states[-1].index)
    if reuse_queries:
        require(caps.encode(views)==(reuse_queries/'views').read_bytes() and controls==load(reuse_queries,'controls'),
                'new source jobs changed the original heads or native cells of the retained query workload')
        return dict(occurrences=incidences,indexed_rows=len(a.rows),registrations=len(a.first),
                    identical_published_states=len(views),old_cells=sum(map(len,controls)))
    if graph:
        cases,answers=load(graph,'requests'),load(graph,'answers')
        for s,v in zip(a.states,load(graph,'views'),strict=True):
            old=Cut.parse(v[2])
            require((old.size,old.raw,old.continuation,old.journal)==
                    (s.cut.size,s.cut.raw,s.cut.continuation,s.cut.journal),'different raw source or original calendar')
            if not grouped:
                require(replace(old,rows=s.cut.rows)==s.cut,'different original emission tape')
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
        wire=engine.query(a,i,size,name,lo,hi,latest_only)
        answer=engine.read(source,latest,log.at(source,*views[i]),new,wire)
        require(sha256(caps.encode(answer)).digest()==e,'different original raw answer')
        requests.append(new);packets.append(wire)
        encoded=caps.decode(wire)
        mode=encoded[1][1] if encoded[0] in (b'BGquery1',b'BGquery2') else encoded[1]
        modes[mode]=modes.get(mode,0)+1
    if folder:
        write(folder,'requests',requests)
        write(folder,'packets',packets)
    return dict(cases=len(cases),occurrences=incidences,indexed_rows=len(a.rows),registrations=len(a.first),roles=modes,
                old_cells=sum(map(len,controls)),packet_bytes=sum(map(len,packets)))


def check(a):
    d,graph=a.directory,a.graph
    trust=Trust(*load(graph,'trust'))
    source=log.verify_source(trust,a.registry_image.read_text().strip(),a.receipts,a.receipt_host,
                             load(graph,'signed-head'),a.sumdb,grouped=a.grouped,joint_births=a.joint_births)
    if a.grouped:
        reject(lambda:log.verify_source(trust,a.registry_image.read_text().strip(),a.receipts,a.receipt_host,
                                        load(graph,'signed-head'),a.sumdb))
    engine=groups if a.grouped else query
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
        answer=engine.read(source,latest,view,req,wire)
        require(sha256(caps.encode(answer)).digest()==e,'unmatched checked raw answer')
        returned+=len(answer)
        if req[4]<req[5]:
            for j,size in enumerate((len(wire),len(old),len(now))):
                totals[j]+=size
        bad=caps.decode(wire)
        body=bad[1] if bad[0] in (b'BGquery1',b'BGquery2') else bad
        mode=body[1]%4
        if mode not in rejected:
            proof_at=-2 if (body[1]%12)//4==2 else -1
            body[proof_at]+=b'x'
            reject(lambda:engine.read(source,latest,view,req,caps.encode(bad)))
            rejected.add(mode)
        if not a.grouped and mode==query.TERMINAL_RANGE and len(bad[7])>=2 and 'short-prefix' not in rejected:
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
    for name in ('directory','graph','corpus','verifier','wasm','reader','image','receipt-host','pause-host','sumdb','registry-image',
                 'reuse-queries'):
        cli.add_argument('--'+name,type=Path)
    cli.add_argument('--receipts',type=Path,nargs='+')
    cli.add_argument('--prefix-receipt',type=Path)
    cli.add_argument('--paused',type=Path,nargs='+')
    cli.add_argument('--cuts',type=int,nargs='+')
    cli.add_argument('--ct-log',choices=('sabre','argon'))
    cli.add_argument('--bits',type=int,default=6)
    cli.add_argument('--grouped',action='store_true')
    cli.add_argument('--joint-births',action='store_true')
    a=cli.parse_args()
    if a.action=='check':
        result=check(a)
    else:
        p,tree,raw,names,frames,ends,_=original(a) if a.corpus else fixture()
        trust=Trust(*load(a.graph,'trust')) if a.graph else Trust('local-fixture',p.policy,p.initial_vm,
                        sha256(b'original program').digest(),p.bits,'00'*32,('00'*32,'00'*32,0))
        require(trust.rules().scope==p.scope,'different original registration policy')
        if a.directory:a.directory.mkdir(exist_ok=True,parents=True)
        result=prepare(p,tree,raw,names,frames,ends,trust,a.graph,a.directory,grouped=a.grouped,joint_births=a.joint_births,
                       reuse_queries=a.reuse_queries)
        if a.action=='fixture':
            result['intermediate_cover_bytes']=geometric_control()
            if a.grouped:result['skipped_overlapping_group_rejected']=overlapping_group_control()
    print(json.dumps(result))
