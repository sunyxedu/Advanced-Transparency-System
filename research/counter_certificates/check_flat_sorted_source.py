"""Exercise historical flat B+ group-source issuance, real transparent receipts and detached old queries."""

import argparse
from collections import defaultdict
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from struct import pack
import subprocess

import check_shared_window_service as originals
from check_alphabetic_menu_large import sha_meter
from ct_balance_log import route
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import flat_sorted_source as flat
from monotone_graph import Reader
from rfc_catalog_query import consistency_path,verify_consistency
from rfc_source_batch import aligned_widths
import shared_manifest_source as original_groups
import shared_window_codec as codec
import snapshot_hash_archive as pages


KINDS=("ordinary","grouped")


def reject(fn):
    try:
        fn()
    except (ValueError,AssertionError):
        return
    raise AssertionError("invalid flat source accepted")


def env(root,threads):
    setting=os.environ.copy()
    setting.pop("RISC0_DEV_MODE",None)
    setting["RISC0_SERVER_PATH"]=str((root/"ct-semantic-vm-2026-11-18/sdk/r0vm").resolve())
    setting["RAYON_NUM_THREADS"]=str(threads)
    return setting


def alterations(m,job):
    outer=job[:len(job)-sum(len(a)+len(b) for a,b in zip(m.frames,m.openings,strict=True))]
    pieces=[]
    for i,(frame,witness) in enumerate(zip(m.frames,m.openings,strict=True)):
        r=Reader(frame)
        size,amount=r.number(4),r.number(4)
        before=m.cuts[i].size
        tiles=r.take(32*len(aligned_widths(before,before+size)))
        refs,openings=[],[]
        opened=Reader(witness)
        for _ in range(amount):
            start=r.at
            r.number(32)
            ref=original_groups._ref(r)
            refs.append(frame[start:r.at])
            openings.append(opened.take(40*ref.count))
        r.done();opened.done()
        pieces.append((size,tiles,refs,openings))

    def remade(chosen,replacement):
        frames=[]
        for i,(size,tiles,rs,ws) in enumerate(pieces):
            refs,opens=replacement if i==chosen else (rs,ws)
            frames.append(pack(">II",size,len(refs))+tiles+b"".join(refs)+b"".join(opens))
        return outer+b"".join(frames)

    yield 'changed-policy',job[:8]+bytes([job[8]^1])+job[9:]
    yield 'trailing-source-bytes',job+b'!'
    i=next(i for i,(_,_,rs,_) in enumerate(pieces) if len(rs)>=2)
    _,_,refs,opens=pieces[i]
    yield 'complete-native-group-omitted',remade(i,(refs[1:],opens[1:]))
    yield 'intact-native-groups-reordered',remade(i,([refs[1],refs[0],*refs[2:]],[opens[1],opens[0],*opens[2:]]))
    changed=[opens[0][:-1]+bytes([opens[0][-1]^1]),*opens[1:]]
    yield 'altered-original-atom',remade(i,(refs,changed))
    for i,(_,_,rs,ws) in enumerate(pieces):
        j=next((j for j,w in enumerate(ws) if len(w)>=80),None)
        if j is not None:
            changed=list(ws)
            w=ws[j]
            changed[j]=w[40:80]+w[:40]+w[80:]
            yield 'reversed-real-group-openings',remade(i,(rs,changed))
            break


def check_answers(s,archive,material,approved,receipt,prior,image,kind,folder):
    epoch_proofs=originals.load(s.graph/("ordinary" if kind=="ordinary" else "group-joint"),"views")
    source_questions=s.requests["ordinary"]
    expected=originals.wanted(s,source_questions)
    gold=originals.load(s.graph,"answers")
    assert len(expected)==len(gold)
    by_epoch=defaultdict(list)
    for i,q in enumerate(source_questions):
        by_epoch[q[0]].append(i)
    confirmed=0
    examples=[]
    for i,source_proof in enumerate(epoch_proofs):
        cut=flat.read_native_cut(approved,*material.opening(i),source_proof)
        assert (cut.size,cut.count,cut.digest)==(archive.heads[i].size,archive.heads[i].count,archive.heads[i].digest)
        rows=by_epoch[i]
        if not rows:
            continue
        for j in rows:
            q=source_questions[j]
            assert q[0]==i and 0<=q[4]<=q[5]<=q[1]<=cut.size
            if kind=="ordinary":
                assert q[7]==s.views["ordinary"][i].mapping
        keys=[(route(source_questions[j][3]),*source_questions[j][4:7]) for j in rows]
        for size,raw in {(source_questions[j][1],source_questions[j][2]) for j in rows}:
            verify_consistency(size,cut.size,raw,cut.raw,consistency_path(s.tree.at(cut.size),size))
        snap=archive.snapshot(i)
        body=snap.prove(keys,s.raw)
        wire,_=codec.encode(body)
        out=pages.read(cut,keys,codec.decode(wire))
        for j,value in zip(rows,out,strict=True):
            assert value==expected[j] and sha256(caps.encode(value)).digest()==gold[j]
        confirmed+=len(rows)
        selected=[]
        if receipt is not None and i and (not examples or i==len(epoch_proofs)-1):
            if cut.size>128 and i==len(epoch_proofs)-1:
                previous=material.cuts[i-1].size
                current=[j for j in rows if source_questions[j][1]==cut.size and
                         previous<=source_questions[j][4]<source_questions[j][5]]
                positives=[j for j in current if any(pos>=previous for pos,_ in expected[j])]
                negatives=[j for j in current if not expected[j]]
                assert positives and negatives
                selected=[min(positives,key=lambda j:(len(expected[j]),j)),negatives[0]]
            else:
                selected=[next((j for j in rows if expected[j]),rows[-1])]
        for j in selected:
            q=list(source_questions[j])
            q[-1]=(s.views['ordinary'][i].mapping if kind=='ordinary' else s.views['grouped'][i].root)
            native_query=[(route(q[3]),*q[4:7])]
            fresh=archive.snapshot(i)
            one=fresh.prove(native_query,s.raw)
            with sha_meter() as native_sha:
                assert pages.read(cut,native_query,one)[0]==expected[j]
            cut_wire,cut_path=material.opening(i)
            # The original CT signed tree head contains a map outside the repeated-object transport vocabulary.
            signed=caps.encode(s.signature) if type(s.signature[0]) is dict else s.signature
            packet=[b"BHcold01",receipt.read_bytes(),prior,signed,cut_wire,list(cut_path),source_proof,
                    list(consistency_path(s.tree.at(cut.size),q[1])),one]
            historical_wire,_=codec.encode(packet)
            physical=historical_wire
            shared,_=codec.encode([cut_wire,list(cut_path),source_proof,packet[7],one])
            if i==len(epoch_proofs)-1:
                tip=[b"BHtip001",receipt.read_bytes(),prior,signed,packet[7],one]
                terminal_wire,_=codec.encode(tip)
                if len(terminal_wire)<len(physical):
                    physical=terminal_wire
                    shared,_=codec.encode([packet[7],one])
            got=flat.read_protected(kind,s.trust,image,s.images[kind],q,codec.decode(physical),s.host,s.notes,pages.read)
            assert got==expected[j]
            suffix=('-q'+str(j)) if cut.size>128 and i==len(epoch_proofs)-1 else ''
            artifact=folder/(kind+'-cut-'+str(i)+suffix)
            artifact.with_suffix('.wire').write_bytes(physical)
            artifact.with_suffix('.question').write_bytes(caps.encode(q))
            if i==len(epoch_proofs)-1:
                wrong=[*q]
                wrong[-1]=bytes([q[-1][0]^1])+q[-1][1:]
                reject(lambda:flat.read_protected(kind,s.trust,image,s.images[kind],wrong,codec.decode(physical),
                                                  s.host,s.notes,pages.read))
                if codec.decode(physical)[0]==b"BHtip001":
                    prior_epoch=[i-1,*q[1:]]
                    reject(lambda:flat.read_protected(kind,s.trust,image,s.images[kind],prior_epoch,
                                                      codec.decode(physical),s.host,s.notes,pages.read))
            event_wire,_=codec.encode(one)
            examples.append(dict(epoch=i,question_ordinal=j,wire_bytes=len(physical),positions=len(got),
                                 original_positions=[pos for pos,_ in got],artifact=artifact.name,
                                 general_historical_wire_bytes=len(historical_wire),
                                 source_context_cached_bytes=len(shared),flat_head_cached_bytes=len(event_wire),
                                 flat_verifier_sha=native_sha,archive_reconstruction_hashes=fresh.hashes,
                                 original_size=q[1],sorted_leaf_count=cut.count))
    cut_wire,path=material.opening(len(material.frames))
    reject(lambda:flat.read_cut(approved,cut_wire[:-1]+bytes([cut_wire[-1]^1]),path))
    if len(epoch_proofs)>1:
        reject(lambda:flat.read_native_cut(approved,cut_wire,path,epoch_proofs[0]))
    return dict(complete_signed_queries=confirmed,detached_examples=examples,catalogued_cuts=len(epoch_proofs)-1)


def detached(case,folder,root,end):
    """This entry point uses trusted public configuration and the delivered packet, never a raw or index archive."""
    from check_online_slot_dictionary import infrastructure
    local=folder/(case if end==128 else case+str(end))
    approvals=json.loads((local/'verify.json').read_bytes())
    image=(folder/'approved/flat_sorted_source.id').read_text().strip()
    results={}
    for kind in KINDS:
        graph,trust,prior_image,host,notes=infrastructure(case,kind,root)
        if end!=128:
            graph=root/'large-original-source-2026-11-22'/case/str(end)/'indexes'/'graph'
        gold=originals.load(graph,'answers')
        original_questions=originals.load(graph/('ordinary' if kind=='ordinary' else 'group-packed'),'requests')
        outputs=[]
        examples=approvals['source_roles'][kind]['detached_examples']
        for i,test in enumerate(examples):
            idx=test['question_ordinal']
            artifact=local/test.get('artifact',kind+'-cut-'+str(test['epoch']))
            q=caps.decode(artifact.with_suffix('.question').read_bytes())
            packet=artifact.with_suffix('.wire').read_bytes()
            assert q[:7]==original_questions[idx][:7]
            if kind=='ordinary':
                assert q==original_questions[idx]
            result=flat.read_protected(kind,trust,image,prior_image,q,codec.decode(packet),host,notes,pages.read)
            assert sha256(caps.encode(result)).digest()==gold[idx]
            if i+1==len(examples):
                wrong=list(q)
                wrong[2]=bytes([q[2][0]^1])+q[2][1:]
                reject(lambda:flat.read_protected(kind,trust,image,prior_image,wrong,codec.decode(packet),
                                                  host,notes,pages.read))
            outputs.append(dict(ordinal=idx,bytes=len(packet),original_positions=[p for p,_ in result],
                                answer_sha256=gold[idx].hex()))
        results[kind]=outputs
    (local/'standalone.json').write_text(json.dumps(results,sort_keys=True)+'\n')
    return results


def run(case,action,folder,root,threads,end,*,preview=False):
    if preview and (action!='probe' or end<=128):
        raise ValueError("an unsealed original source can only be used for an extended execution probe")
    if end==128:
        s=originals.open128(case,temporary=root)
    else:
        from original_extension_indexes import build_case
        s=build_case(case,end,verified=action!='probe',root=root,folder=root/'large-original-source-2026-11-22',
                     preview=preview)
    archive=pages.Archive(stride=2,top_level=3)
    m=flat.Material(s,archive)
    assert getattr(s.grouped,'group_nodes',None) and s.ordinary.tapes
    if action=='probe':
        assert end>128
        certified=[(bytes.fromhex(s.images[k]),s.receipts[k].with_suffix('.expected').read_bytes()) for k in KINDS]
    else:
        certified=[(bytes.fromhex(s.images[k]),verified_journal(s.host,s.images[k],s.receipts[k])) for k in KINDS]
    job,wanted=m.job(certified)
    local=folder/(case if end==128 else case+str(end))
    local.mkdir(parents=True,exist_ok=True)
    for name,data in [('input',job),('expected',wanted)]:
        path=local/name
        if path.exists():
            assert path.read_bytes()==data
        else:
            path.write_bytes(data)
    program=folder/'approved/flat_sorted_source.bin'
    image=(folder/'approved/flat_sorted_source.id').read_text().strip()
    assumptions=[s.receipts[k] for k in KINDS]
    environment=env(root,threads)
    def host(mode,inp,output,log,extras=(),valid=True,priors=None):
        supplied=assumptions if priors is None else priors
        with (local/log).open('w') as f:
            result=subprocess.run([s.host,mode,program,local/inp,local/output,*extras,*supplied],env=environment,
                                  stdout=f,stderr=f)
        assert (result.returncode==0)==valid
        if not valid:
            message=(local/log).read_text()
            assert 'guest' in message.lower() or 'panic' in message.lower(),message
    from detached_graph_read import signed_link
    signed_size,_=signed_link(s.trust.origin,s.signature,m.cuts[-1],s.notes)
    info=dict(case=case,end=end,image=image,actual_signed_original_size=signed_size,
              input_bytes=len(job),journal_bytes=len(wanted),genuine_group_opening_bytes=sum(map(len,m.openings)),
              opened_occurrences=sum(map(len,m.records)),declared_route_groups=sum(int.from_bytes(f[4:8],'big') for f in m.frames),
              cuts=[dict(epoch=v.epoch,original_size=v.size,posting_count=v.count,original_root=v.raw.hex(),
                         native_flat_root=v.digest.hex(),source_chain=v.chain.hex()) for v in m.cuts],
              catalogue_root=m.catalogue.root().hex(),
              sorted_internal_joins=sum(w['internal_hashes'] for w in archive.work))
    # NPATOM01=1 block, NPJOIN01=3, BHentry1 leaf=2, ASbranch=2.
    info['posting_openings_and_flat_directory_sha_blocks']=(6*info['opened_occurrences']-3*info['declared_route_groups']
                                                            +2*info['sorted_internal_joins'])
    if action=='probe':
        exe=root/'large-original-source-2026-11-22/target/release/flat_source_cost'
        claims=[v for k in KINDS for v in (s.images[k],s.receipts[k].with_suffix('.expected'))]
        with (local/'probe.log').open('w') as fp:
            subprocess.run([exe,program,local/'input',local/'conditional.journal',*claims],
                           check=True,stdout=fp,stderr=fp,env=environment)
        assert (local/'conditional.journal').read_bytes()==wanted
        current_carry=root/'large-original-source-2026-11-22'/case/str(end)/'published'/str(len(m.frames))/'source.receipt'
        info.update(probe_only=True,proof_generated=False,source_carry_verified=not preview or current_carry.is_file(),
                    user_cycles=int(re.search(r'user_cycles=(\d+)',(local/'probe.log').read_text())[1]))
    if action in ('execute','prove','negative'):
        host('execute','input','executed','execute.log')
        assert (local/'executed').read_bytes()==wanted
        info['user_cycles']=int(re.search(r'user_cycles=(\d+)',(local/'execute.log').read_text())[1])
    if action=='negative':
        failed=[]
        for name,wrong in alterations(m,job):
            (local/'negative.input').write_bytes(wrong)
            host('execute','negative.input','rejected','reject-'+name+'.log',valid=False)
            failed.append(name)
        other=originals.open128('go' if case=='sabre' else 'sabre')
        foreign=bytes.fromhex(other.images['grouped']),verified_journal(other.host,other.images['grouped'],other.receipts['grouped'])
        mixed,_=m.job([certified[0],foreign])
        (local/'mixed-genuine.input').write_bytes(mixed)
        host('execute','mixed-genuine.input','rejected','reject-mixed-genuine-issuers.log',valid=False,
             priors=[s.receipts['ordinary'],other.receipts['grouped']])
        failed.append('individually-genuine-but-different-source-BI-BG2-receipts')
        info['native_rejections']=failed
    if action=='prove':
        host('prove','input','receipt','prove.log',('succinct',))
    if action in ('prove','verify','execute'):
        receipt=local/'receipt' if action!='execute' else None
        if receipt is not None:
            assert verified_journal(s.host,image,receipt)==wanted
            info.update(receipt_bytes=receipt.stat().st_size,receipt_sha256=sha256(receipt.read_bytes()).hexdigest())
        results={}
        for kind,(_,prior) in zip(KINDS,certified,strict=True):
            approved=(flat.cold(kind,s.trust,image,receipt,s.images[kind],prior,s.signature,s.host,s.notes)
                      if receipt is not None else flat.bind(kind,s.trust,s.images[kind],prior,wanted,s.signature,s.notes))
            results[kind]=check_answers(s,archive,m,approved,receipt,prior,image,kind,local)
            reject(lambda:flat.bind(kind,s.trust,'00'*32,prior,wanted,s.signature,s.notes))
        info['source_roles']=results
    (local/(action+'.json')).write_text(json.dumps(info,sort_keys=True)+'\n')
    return info


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('action',choices=('probe','execute','negative','prove','verify','detached'))
    cli.add_argument('case',choices=('sabre','go'))
    cli.add_argument('--folder',type=Path,default=Path('tmp/flat-sorted-source-2026-11-22'))
    cli.add_argument('--source-root',type=Path,default=Path('tmp'))
    cli.add_argument('--threads',type=int,default=12)
    cli.add_argument('--end',type=int,default=128)
    cli.add_argument('--preview',action='store_true',help='probe mode only: allow original source claims still being proved')
    args=cli.parse_args()
    result=(detached(args.case,args.folder,args.source_root,args.end) if args.action=='detached'
            else run(args.case,args.action,args.folder,args.source_root,args.threads,args.end,preview=args.preview))
    print(json.dumps(result,sort_keys=True))
