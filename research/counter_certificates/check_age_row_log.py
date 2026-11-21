"""Verify the same complete old query windows using suffix-sensitive native resource authentication."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import age_row_log as log
from check_causal_graph_log import fixture, original, reject
from check_signed_projection import load, write
from detached_graph_read import Trust
import external_prefix_caps as caps
from packed_digit_runs import require


def prepare(p, tree, raw, names, frames, ends, trust, graph=None, folder=None):
    archive = log.Archive(p,tree,raw)
    snapshots = [tuple(r.wire() for r in archive.rows)]
    start = 0
    for frame,end in zip(frames,ends,strict=True):
        archive.append(frame,names[start:end])
        snapshots.append(tuple(r.wire() for r in archive.rows))
        start=end
    old_source = (p,archive.states[-1],None,None)
    points = rewritten = 0
    controls = []
    for i,state in enumerate(archive.states):
        view = log.at(old_source,*archive.issued(i))
        require(view.root == state.root and view.cut == state.cut, 'wrong original age-forest publication')
        exact = []
        for j, old_wire in enumerate(snapshots[i]):
            body = archive.rows[j].wire()
            _, proof = archive.store.open(j)
            clipped = log.old_row(old_source,view,j,body,proof).wire()
            require(clipped == old_wire,'different original native age-forest cell')
            rewritten += clipped != body
            exact.append([j,body,proof,sha256(old_wire).digest()])
            points += 1
        controls.append(exact)
        require(log.old_row(old_source,view,view.cut.rows,None,None) is None,'incorrect future ordinal')

    if folder is not None:
        for stop in range(1,len(archive.states)):
            for first in sorted({0,stop-1}):
                wire, expected = archive.job(trust,first,stop)
                (folder/f'{first}-{stop}.input').write_bytes(wire)
                (folder/f'{first}-{stop}.expected').write_bytes(expected)
        write(folder,'controls',controls)
        write(folder,'views',[archive.issued(i) for i in range(len(archive.states))])
    if graph:
        cases, expected = load(graph,'requests'), load(graph,'answers')
        for state,v in zip(archive.states,load(graph,'views'),strict=True):
            require(state.cut.wire() == v[2], 'different source, issuance or row semantics in the paired experiment')
    else:
        cases,expected=[],[]
        keys=sorted({k for group in names for k in group})+[b'absent-general-log-key']
        for i,s in enumerate(archive.states):
            for q in range(s.cut.size+1):
                for name in keys:
                    for latest in (False,True):
                        lo=q//2 if latest else 0
                        wanted=tuple((j,raw[j]) for j in range(lo,q) if name in names[j])
                        cases.append([i,q,tree.at(q).root,name,lo,q,latest,None])
                        expected.append(sha256(caps.encode(wanted[-1:] if latest else wanted)).digest())
    proof_size = sum(len(v[2]) for v in archive.witnesses)
    archive.release_through(archive.states[-1].index)
    require(not archive.frames and not archive.witnesses,'old transition retention')
    reqs,packets=[],[]
    point_bytes = 0
    for req,golden in zip(cases,expected,strict=True):
        i,size,_,name,lo,hi,latest,_ = req
        request=[*req[:-1],archive.states[i].root]
        packet=archive.query(i,size,name,lo,hi,latest)
        answer=log.read(old_source,archive.states[i],request,packet)
        require(sha256(caps.encode(answer)).digest()==golden, 'age-forest returned different original records')
        point_bytes += len(caps.decode(packet)[-1])
        reqs.append(request);packets.append(packet)
    if folder:
        write(folder,'requests',reqs);write(folder,'packets',packets)
    return dict(cases=len(cases), exact_old_rows=points, rewound=rewritten, all_source_proofs_released=True,
                native_batch_proof_bytes=proof_size, native_point_bytes=point_bytes, packet_bytes=sum(map(len,packets)))


def check(a):
    folder, graph = a.directory,a.graph
    trust = Trust(*load(graph,'trust'))
    source = log.verify_source(trust,a.age_image.read_text().strip(),a.receipts,a.receipt_host,load(graph,'signed-head'),a.sumdb)
    views=[log.at(source,*v) for v in load(folder,'views')]
    requests, packets, golden = load(folder,'requests'),load(folder,'packets'),load(graph,'answers')
    returned = total = 0
    for req,packet,e in zip(requests,packets,golden,strict=True):
        result = log.read(source,views[req[0]],req,packet)
        require(sha256(caps.encode(result)).digest() == e,'old age-forest answer differs from real raw bytes')
        returned += len(result)
    for view, items in zip(views,load(folder,'controls'),strict=True):
        for j,body,proof,e in items:
            old = log.old_row(source,view,j,body,proof)
            require(sha256(old.wire()).digest()==e,'incorrect native original age-forest resource')
            total += 1
    i=requests[0][0]
    reject(lambda:log.read(source,views[i],[*requests[0][:-1],bytes(32)],packets[0]))
    wrong=caps.decode(packets[0])
    wrong[-1]+=b'x'
    reject(lambda:log.read(source,views[i],requests[0],caps.encode(wrong)))
    ordinary=load(graph/'ordinary','strict') if (graph/'ordinary'/'strict').exists() else []
    current=load(graph/'ordinary','current') if (graph/'ordinary'/'current').exists() else []
    return dict(cases=len(packets),returned=returned,old_original_rows=total,signed_size=source[2],
                original_issued_sizes=[v.cut.size for v in views],packet_bytes=sum(map(len,packets)),
                fixed_graph_bytes=sum(map(len,load(graph,'packets'))),ordinary_strict_bytes=sum(map(len,ordinary)),
                ordinary_current_bytes=sum(map(len,current)),receipt_bytes=sum(f.stat().st_size for f in a.receipts))


if __name__=='__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('action',choices=('prepare','check','fixture'))
    for name in ('directory','graph','corpus','verifier','wasm','reader','image','receipt-host','pause-host','sumdb','age-image'):
        cli.add_argument('--'+name,type=Path)
    cli.add_argument('--receipts', type=Path,nargs='+')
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
        require(trust.rules().scope==p.scope,'different original source setup')
        if a.directory: a.directory.mkdir(parents=True,exist_ok=True)
        result=prepare(p,tree,raw,names,frames,ends,trust,a.graph,a.directory)
    print(json.dumps(result))
