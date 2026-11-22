"""Extend a certified full key service without touching the old normalization proofs."""

import argparse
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
import raw_window_replay as raw_replay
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


def resume_plan(case,end,folder,*,native=False):
    from rfc_source_batch import aligned_widths
    s,out,full,_,_,cp,orig=inventory(case,end,folder)
    ends=[v.size for v in s.views['ordinary']]
    base=256 if case=='sabre' and end>256 else 128
    cut=ends.index(base)
    before=src.Publisher(s,stop=cut)
    tail=src.Publisher(s,first=cut)
    if tail.stop-tail.first!=1:
        raise ValueError("request the immediate successor of the retained snapshot")
    pub=ranges.Publisher([before,tail])
    static=Path('tmp/alphabetic-source-2026-11-22/nested')
    old=static/case/f"0-{cut}"/'receipt'
    if base==128:
        old=static/case/'receipt'
    else:
        old=folder/case/str(base)/'snapshot'/'receipt'
    prefix_image=(static/'alphabetic_source.id').read_text().strip()
    prefix_claim=verified_journal(s.host,prefix_image,old)
    peak=[]
    a=0
    for w in aligned_widths(0,base):
        peak.append(s.tree.at(base).subroot(a,w))
        a+=w
    headers=original.source_headers(s)[cut:]
    range_id=(folder/'alphabetic_source.id').read_text().strip()
    if native:
        pairs=[(bytes.fromhex(s.images[k]),verified_journal(s.host,s.images[k],s.receipts[k])) for k in ('ordinary','grouped')]
        prior_files=[s.receipts[k] for k in ('ordinary','grouped')]
    else:
        pairs=orig
        prior_files=[cp]
    data,expected=pub.job(bytes.fromhex(range_id),pairs,headers=headers,prefix=(bytes.fromhex(prefix_image),prefix_claim,peak))
    directory=out/("resume-native" if native else "resume")
    directory.mkdir(exist_ok=True)
    (directory/'input').write_bytes(data)
    (directory/'expected').write_bytes(expected)
    cfg=folder/'resume'
    assumptions=[*prior_files,old,out/'range'/'receipt']
    meta=dict(host=str(s.host),binary=str(cfg/'alphabetic_ranges.bin'),image=(cfg/'alphabetic_ranges.id').read_text().strip(),
              assumptions=list(map(str,assumptions)))
    (directory/'job.json').write_text(json.dumps(meta)+'\n')
    return s,pub,prefix_image,meta["image"],range_id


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
    return raw_replay.answers(rows,labels,requests)


def replay_control(s,q):
    evidence,raw=raw_replay.material(s.trust,s.signature,s.tree,s.raw,s.notes,q)
    packet,_=replay.pack(evidence,raw)
    checked=raw_replay.read(s.trust,s.reader,s.wasm,s.notes,q,packet)
    return checked,dict(records=len(raw),cold_bytes=len(packet))


def check(case,end,folder,*,resume=False):
    s,out,full,pub,parts,cp,_=inventory(case,end,folder)
    link=signed.prove(s.trust.origin,s.signature,s.tree,end,s.notes,digest_only=True)
    static=Path('tmp/alphabetic-source-2026-11-22/nested')
    range_id=(folder/'alphabetic_source.id').read_text().strip()
    image=(static/'alphabetic_source.id').read_text().strip()
    combined=(folder/'raw/alphabetic_ranges.id').read_text().strip()
    fees={n:(out/n/'receipt').stat().st_size for n in ('snapshot','range','combined')}
    if resume:
        _,continued,prefix_image,resume_image,_=resume_plan(case,end,folder)
        fees['resume']=(out/'resume/receipt').stat().st_size
    results={}
    for label,q in patterns(s).items():
        actual=oracle(s.raw,s.labels,q)
        replayed,control=replay_control(s,q)
        assert actual==replayed
        prices={'raw':control}
        original,stats=mapped.original_frames(s,q)
        native_wire,_=transport.encode(original)
        native_context=caps.encode([cp.read_bytes(),link])
        assert mapped.read_original_frames(s.trust,s.host,s.notes,q,native_context,transport.decode(native_wire))[0]==actual
        prices['original_mapper']=dict(bytes=len(native_wire)+len(native_context),context=len(native_context),
                                       proof=len(native_wire),frames=stats['expanded_epochs'])
        for weighted in (False,True):
            one=mapped.build(full,s.tree,s.raw,q,weighted=weighted)
            two,_=ranges.build(s,pub,'mapper',q,weighted=weighted)
            options=[('snapshot',one),('combined',two)]
            if resume:
                options.append(('resume',ranges.build(s,continued,'mapper',q,weighted=weighted)[0]))
            for which,packet in options:
                wire,_=transport.encode(packet)
                receipt=(out/which/'receipt').read_bytes()
                if which=='snapshot':
                    context=caps.encode([receipt,link])
                    answers=mapped.cold(s.trust,image,s.host,s.notes,q,context,transport.decode(wire))[0]
                else:
                    context=caps.encode([receipt,b'',link])
                    program=resume_image if which=='resume' else combined
                    base_program=prefix_image if which=='resume' else None
                    answers=ranges.cold('mapper',s.trust,program,range_id,s.trust.raw_image.hex(),s.host,s.notes,
                                        q,context,transport.decode(wire),prefix_image=base_program)[0]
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
    p.add_argument('action',choices=('prepare','prepare-range','prepare-resume','prove','check'))
    p.add_argument('case',choices=('go','sabre'))
    p.add_argument('end',type=int)
    p.add_argument('--job',choices=('snapshot','combined','range','resume','resume-native'))
    p.add_argument('--resumed',action='store_true')
    p.add_argument('--native',action='store_true')
    p.add_argument('--folder',type=Path,default=Path('tmp/range-source-2026-11-22'))
    a=p.parse_args()
    if a.action=='prove':
        print(json.dumps(prove(a.folder/a.case/str(a.end)/a.job)))
    elif a.action=='check':
        print(json.dumps(check(a.case,a.end,a.folder,resume=a.resumed),sort_keys=True))
    elif a.action=='prepare-resume':
        _,pub,_,image,_=resume_plan(a.case,a.end,a.folder,native=a.native)
        print(json.dumps(dict(range_size=pub.size,resolved_prefix=pub.archives[0].size,image=image)))
    elif a.action=='prepare-range':
        print(json.dumps(prepare_range(a.case,a.end,a.folder)))
    else:
        print(json.dumps(prepare(a.case,a.end,a.folder),sort_keys=True))
