"""Extend a certified full key service without touching the old normalization proofs."""

import argparse
from collections import defaultdict
from hashlib import sha256
import json
import os
from pathlib import Path
from random import Random
import subprocess
from types import SimpleNamespace

import alphabetic_range_service as ranges
import alphabetic_source as src
from check_ct_certified_service import policy
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import mapper_directory_service as mapped
from original_extension_indexes import build_case
from packed_digit_runs import require
from rank_page_cover import Directory
import shared_manifest_source as original
import shared_window_codec as transport
import shared_window_genesis as replay
import shared_window_genesis_head as signed


def inventory(case,end,folder):
    s=build_case(case,end,verified=False)
    stages=folder/case/str(end)
    stages.mkdir(exist_ok=True,parents=True)
    views=s.views['ordinary']
    total=len(views)-1
    old=next(i for i,v in enumerate(views) if v.size==128)
    bounds=[0,2,old,*range(old+1,total+1)]
    archives=[src.Publisher(s,first=a,stop=b) for a,b in zip(bounds,bounds[1:])]
    parts=[]
    for i,a in enumerate(archives):
        if a.stop<=old:
            path=folder/case/f'{a.first}-{a.stop}'
        else:
            path=folder/case/str(a.size)/'range'
        parts.append(path/'receipt')
    pub=ranges.Publisher(archives)
    cp=Path('tmp/large-original-source-2026-11-22')/case/str(end)/'published'/str(total)/'source.receipt'
    previous=verified_journal(s.host,s.trust.raw_image.hex(),cp)
    full=src.Publisher(s)
    require(previous==mapped.source_journal(s.trust.policy,end,total,full.chain),"different earlier CARRY1 source")
    return s,stages,full,pub,parts,cp,[(s.trust.raw_image,previous)]


def prepare(case,end,folder):
    s,out,full,pub,parts,cp,prior=inventory(case,end,folder)
    static=Path('tmp/alphabetic-source-2026-11-22/nested')
    def job(name,binary,image,made,assumptions):
        target=out/name
        target.mkdir(exist_ok=True)
        data,claim=made
        (target/'input').write_bytes(data)
        (target/'expected').write_bytes(claim)
        meta=dict(host=str(s.host),binary=str(binary),image=image,assumptions=list(map(str,assumptions)))
        (target/'job.json').write_text(json.dumps(meta)+'\n')
    for arch,path,claim in zip(pub.archives,parts,pub.journals,strict=True):
        if path.parent!=out/'range':
            assert (path.parent/'expected').read_bytes()==claim
    range_id=(folder/'alphabetic_source.id').read_text().strip()
    job('range',folder/'alphabetic_source.bin',range_id,pub.archives[-1].range_job(),[])
    job('snapshot',static/'alphabetic_source.bin',(static/'alphabetic_source.id').read_text().strip(),
        full.job(prior,weighted=True),[cp])
    job('combined',folder/'raw/alphabetic_ranges.bin',(folder/'raw/alphabetic_ranges.id').read_text().strip(),
        pub.job(bytes.fromhex(range_id),prior,headers=original.source_headers(s)),[cp,*parts])
    return dict(size=end,frames=pub.epochs,range_partitions=[(a.first,a.stop) for a in pub.archives],
                reused_prefix_receipts=len(parts)-1,genuine_original=cp.stat().st_size)


def prove(out):
    job=json.loads((out/'job.json').read_bytes())
    env=dict(os.environ,RISC0_DEV_MODE='0')
    for mode,name,args in [('execute','executed',[]),('prove','receipt',['succinct'])]:
        if mode=='prove' and (out/name).is_file():
            continue
        with (out/(mode+'.log')).open('w') as log:
            subprocess.run([job['host'],mode,job['binary'],out/'input',out/name,*args,*job['assumptions']],
                           env=env,stdout=log,stderr=log,check=True)
    got=verified_journal(Path(job['host']),job['image'],out/'receipt')
    assert got==(out/'expected').read_bytes()==(out/'executed').read_bytes()
    (out/'verified').write_bytes(got)
    return dict(receipt=(out/'receipt').stat().st_size,sha256=sha256((out/'receipt').read_bytes()).hexdigest())


def prepare_range(case,end,folder):
    """The transferable range relation can be proved before an issuer endorses its terminal chain."""
    from check_shared_window_genesis import config
    from monotone_graph import Reader
    from source_public_sample import load
    import checkpoint_manifest as manifest
    source=Path("tmp/large-original-source-2026-11-22")/case/str(end)
    _,trust,_,wasm,reader,notes=config(case)
    root=Path("tmp")
    path=root/"checkpoint-boundaries-2026-11-19"/("sabre8192.json" if case=="sabre" else "go49152.json")
    verifier=Path(__file__).resolve().parent/"ct_public_prefix.py" if case=="sabre" else notes
    sample=load(path.read_bytes(),verifier,case if case=="sabre" else None)
    tape=Reader((source/"normalized").read_bytes())
    require(tape.take(8)==original.TAG,"different original normalized stream")
    chain=sha256(b"CPCHAIN0").digest()
    cuts=[SimpleNamespace(size=0,raw=TreeHash.empty)]
    names=[]
    with policy(reader,wasm,trust.policy) as project:
        while tape.at<len(tape.data):
            start=cuts[-1].size
            m=original._payload(tape,trust.policy,start,tape.number(4),tape.number(4))
            stop=start+m.count
            raw=sample.slice(start,stop)
            labels=project(raw)
            reference,_=manifest.make(trust.policy,start,raw,labels)
            require(reference.statement()==m.statement(),"different original policy groups")
            names.extend(labels)
            previous=chain
            chain=sha256(b"CPCHAIN1"+chain+m.statement()).digest()
            cuts.append(SimpleNamespace(size=stop,raw=sample.tree.at(stop).root))
    require(cuts[-1].size==end,"wrong proposed source range")
    fixture=SimpleNamespace(trust=trust,raw=sample.slice(0,end),labels=names,views={"ordinary":cuts})
    last=src.Publisher(fixture,first=len(cuts)-2,entering_chain=previous)
    data,expected=last.range_job()
    require(last.chain==chain,"different independently generated range")
    target=folder/case/str(end)/"range"
    target.mkdir(exist_ok=True,parents=True)
    (target/"input").write_bytes(data)
    (target/"expected").write_bytes(expected)
    host=root/"ct-semantic-vm-2026-11-18/target/release/ct-semantic-host"
    (target/"job.json").write_text(json.dumps(dict(host=str(host),binary=str(folder/"alphabetic_source.bin"),
        image=(folder/"alphabetic_source.id").read_text().strip(),assumptions=[]))+'\n')
    return dict(first=last.first,stop=last.stop,source_from=last.base,source_to=end,authorized_source_required_at_fusion=True)


def patterns(s):
    n=len(s.raw)
    z=b'never-observed-in-source-adapter'
    names=sorted({k for row in s.labels for k in row})
    assert z not in names
    end=lambda k,lo,hi,last:[n,s.tree.at(n).root,k,lo,hi,last]
    hit=next(k for r in reversed(s.labels[:n]) for k in r)
    sampled=Random(108)
    rich=[]
    for j in range(256):
        size=sampled.randrange(n+1)
        lo,hi=sorted((sampled.randrange(size+1),sampled.randrange(size+1)))
        rich.append([size,s.tree.at(size).root,z if j%7==0 else sampled.choice(names),lo,hi,bool(j%2)])
    rich+=[end(hit,128,n,True),end(z,128,n,False)]
    # The last two are exactly the old application's original raw/key/window semantics.
    return dict(latest=[end(hit,0,n,True)],absent=[end(z,0,n,False)],
                tail=[end(k,128,n,f) for k in names+[z] for f in (True,False)],
                old_sparse=[end(k,0,8,f) for k in [hit,z] for f in (False,True)],
                mixed=rich,dense=[q[1:-1] for q in s.requests['ordinary']])


def oracle(rows,labels,requests):
    hits=defaultdict(list)
    for i,names in enumerate(labels):
        for key in set(names):
            hits[key].append(i)
    answers=[]
    from bisect import bisect_left
    for _,_,k,lo,hi,last in requests:
        v=hits[k]
        a,b=bisect_left(v,lo),bisect_left(v,hi)
        answers.append(tuple((i,rows[i]) for i in v[max(a,b-1) if last else a:b]))
    return tuple(answers)


def replay_control(s,q):
    top=max((v[0] for v in q),default=0)
    need=max((v[4] for v in q if v[3]<v[4]),default=0)
    assert need<=top
    partial=s.tree.at(need)
    pins={v[0]:v[1] for v in q}
    signed_head=signed.prove(s.trust.origin,s.signature,s.tree,top,s.notes,digest_only=need!=top)
    extra=[]
    if top!=need:
        def supply(a,w):
            value=s.tree.at(top).subroot(a,w)
            extra.append(value)
            return value
        got,_=signed.roots_and_cover(partial,sorted({need,*pins}),supply,pins)
        assert got[need]==partial.root and all(got[i]==h for i,h in pins.items())
    packet,_=replay.pack([signed_head,b''.join(extra)],s.raw[:need])
    evidence,raw,module=replay.unpack(packet,need)
    assert module is None
    tree=Directory(TreeHash,True)
    for row in raw:
        tree.append_leaf(TreeHash.leaf(row))
    if need==top:
        assert not evidence[1]
        signed.read(s.trust.origin,tree.at(need),evidence[0],s.notes)
        require(all(tree.at(i).root==h for i,h in pins.items()),"incorrect earlier raw input")
    else:
        signed.read_digest(s.trust.origin,top,pins[top],evidence[0],s.notes)
        from monotone_graph import Reader
        pieces=Reader(evidence[1])
        linked,_=signed.roots_and_cover(tree.at(need),sorted({need,*pins}),lambda a,w:pieces.take(32),pins)
        require(linked[need]==tree.at(need).root and all(linked[i]==h for i,h in pins.items()),"incorrect later raw pin")
        pieces.done()
    names=[]
    with policy(s.reader,s.wasm,s.trust.policy) as run:
        for i in range(0,len(raw),256):
            names.extend(run(raw[i:i+256]))
    assert list(map(tuple,s.labels[:need]))==list(map(tuple,names))
    return oracle(raw,names,q),dict(records=need,cold_bytes=len(packet))


def check(case,end,folder):
    s,out,full,pub,parts,cp,_=inventory(case,end,folder)
    link=signed.prove(s.trust.origin,s.signature,s.tree,end,s.notes,digest_only=True)
    static=Path('tmp/alphabetic-source-2026-11-22/nested')
    range_id=(folder/'alphabetic_source.id').read_text().strip()
    image=(static/'alphabetic_source.id').read_text().strip()
    combined=(folder/'raw/alphabetic_ranges.id').read_text().strip()
    fees={n:(out/n/'receipt').stat().st_size for n in ('snapshot','range','combined')}
    results={}
    for label,q in patterns(s).items():
        actual=oracle(s.raw,s.labels,q)
        replayed,control=replay_control(s,q)
        assert actual==replayed
        prices={'raw':control}
        for weighted in (False,True):
            one=mapped.build(full,s.tree,s.raw,q,weighted=weighted)
            two,_=ranges.build(s,pub,'mapper',q,weighted=weighted)
            for which,packet in [('snapshot',one),('combined',two)]:
                wire,_=transport.encode(packet)
                receipt=(out/which/'receipt').read_bytes()
                if which=='snapshot':
                    context=caps.encode([receipt,link])
                    answers=mapped.cold(s.trust,image,s.host,s.notes,q,context,transport.decode(wire))[0]
                else:
                    context=caps.encode([receipt,b'',link])
                    answers=ranges.cold('mapper',s.trust,combined,range_id,s.trust.raw_image.hex(),s.host,s.notes,
                                        q,context,transport.decode(wire))[0]
                assert answers==actual
                prices[which+('-weighted' if weighted else '-regular')]=dict(bytes=len(context)+len(wire),
                                        context=len(context),proof=len(wire))
        results[label]=dict(queries=len(q),returned=sum(map(len,actual)),distinct=len({p for v in actual for p,_ in v}),prices=prices)
    report=dict(case=case,source_records=end,source_epochs=pub.epochs,sample_size=s.tree.count,
                native_origin=signed.read_digest(s.trust.origin,end,full.raw,link,s.notes)[0],
                source_receipt_bytes=cp.stat().st_size,new_receipts=fees,source_proof_sha256=sha256(cp.read_bytes()).hexdigest(),
                reused=[str(p) for p in parts[:-1]],workloads=results)
    (out/'raw-service.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    return {k:[v['prices'][arm].get('cold_bytes',v['prices'][arm].get('bytes')) for arm in ('raw','snapshot-regular','combined-regular')] for k,v in results.items()}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('prepare','prepare-range','prove','check'))
    p.add_argument('case',choices=('go','sabre'))
    p.add_argument('end',type=int)
    p.add_argument('--job',choices=('snapshot','combined','range'))
    p.add_argument('--folder',type=Path,default=Path('tmp/range-source-2026-11-22'))
    a=p.parse_args()
    if a.action=='prove':
        print(json.dumps(prove(a.folder/a.case/str(a.end)/a.job)))
    elif a.action=='check':
        print(json.dumps(check(a.case,a.end,a.folder),sort_keys=True))
    elif a.action=='prepare-range':
        print(json.dumps(prepare_range(a.case,a.end,a.folder)))
    else:
        print(json.dumps(prepare(a.case,a.end,a.folder),sort_keys=True))
