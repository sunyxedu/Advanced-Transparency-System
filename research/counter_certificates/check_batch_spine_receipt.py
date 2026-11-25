"""Verify genuine batch-spine old-window results, compare matched complete envelopes and reject altered evidence."""

from argparse import ArgumentParser
from bisect import bisect_left
from contextlib import closing
from copy import deepcopy
from dataclasses import astuple
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

import batch_spine_receipt_read as api
import batch_spine_source as source
import backward_radix_read as old_read
import backward_radix_source as old_source
import frequency_bank_source as frequency
from check_causal_cochange_origin import public
from check_frequency_bank_source import evidence as frequency_proof
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode
from multihead_repair_receiver import best_transport
from ordered_catalog_cold_crossover import best,unpack
from packed_digit_runs import require
from public_repair_service import wire
from rank_page_cover import Directory
from shared_window_genesis_head import prove as signed_prefix
from vindex_external_audit import SourceValues


def trust_config(case):
    _,trust,_,_,notes=public(case)
    return [astuple(trust),str(source.HOST),str(Path(notes).resolve()),source.IMAGE.read_text().strip()]


def detached(cfg,qs,packet,bad=False):
    with TemporaryDirectory() as name:
        d=Path(name);c=d/'trust';request=d/'queries'
        c.write_bytes(encode(cfg));request.write_bytes(encode(qs))
        start=perf_counter()
        proc=subprocess.run([sys.executable,Path(api.__file__).resolve(),c,request],cwd=d,input=packet,capture_output=True)
        elapsed=perf_counter()-start
    if bad:
        require(proc.returncode!=0,'accepted altered original source, old head, raw row, or index evidence')
        return proc.stderr.decode(errors='replace').splitlines()[-1][:220]
    require(proc.returncode==0,proc.stderr.decode(errors='replace')[-900:])
    return decode(proc.stdout),elapsed


def rate(tag,data,signature,proof,compressed):
    obj=[tag,data,signature,[proof]]
    w,codec=best(obj,compressed)
    marginal,mcodec=best_transport([tag,signature,[proof]])
    return w,dict(complete=len(w),transport=codec,receipt_bare=len(data),receipt_compressed=len(compressed),
                  marginal_with_separator=len(marginal)+8,marginal_codec=mcodec,packet_sha256=sha256(w).hexdigest())


def verify(case,n):
    job=source.prepare(case,n);arch=api.provision(job);cfg=trust_config(case)
    folder=source.AREA/(case+str(n))
    journal=(folder/'journal').read_bytes()
    require(journal==job.expected,'no independently executed native source root')
    receipt=(folder/'receipt').read_bytes() if (folder/'receipt').is_file() else None
    if receipt:
        require(source.stock_journal(folder/'receipt')==journal,'unresolved or different original native proof')
    signed=source.bind(journal,job.original.trust,job.original.signed,job.original.notes)
    raw=Directory(TreeHash,True)
    for b in job.records:raw.append_leaf(TreeHash.leaf(b))
    epoch_rows=[];gold=[];proofs=[];hot_queries=[];sample=None
    current=job.cuts[0]
    g=[0,0,current.raw,b'!!empty-genesis!!',0,0,False,current.root()]
    go=api.evidence(job,arch,raw,g)
    require(api.read(journal,g,go)==[],'bad authentic genesis')
    if receipt:
        epoch_rows.append(g);gold.append([]);proofs.append(go)
    count=0
    for cut in job.cuts[1:]:
        require(raw.at(cut.end).root==cut.raw,'different actual chronological prefix')
        names=sorted(job.original.names)
        hot=max(names,key=lambda k:bisect_left(job.original.names[k],cut.end))
        hot_queries.append([cut.epoch,cut.end,cut.raw,hot,0,cut.end,False])
        if n>16:names=list(dict.fromkeys((hot,names[0],names[-1])))
        for key in [*names,b'!!ats-not-present!!']:
            ps=job.original.names.get(key,())
            windows=([(lo,hi) for lo in range(cut.end+1) for hi in range(lo,cut.end+1)] if n<=16 else
                     [(0,cut.end),(cut.end//4,cut.end//2),(cut.end//2,cut.end),(cut.end,cut.end)])
            for lo,hi in windows:
                for last in (False,True):
                    q=[cut.epoch,cut.end,cut.raw,key,lo,hi,last,cut.root()]
                    evidence=api.evidence(job,arch,raw,q)
                    hits=ps[bisect_left(ps,lo):bisect_left(ps,hi)]
                    if last:hits=hits[-1:]
                    actual=api.read(journal,q,evidence)
                    require(actual==[(p,job.records[p]) for p in hits],'original bounds or bytes differ')
                    count+=1
                    if receipt:
                        epoch_rows.append(q);proofs.append(evidence);gold.append([[p,b] for p,b in actual])
                    if sample is None and hits and last and cut.epoch==1:sample=q,evidence
    out=dict(case=case,raw_size=n,external_signed_size=signed,snapshot_count=len(job.dates),stock_sealed=receipt is not None,
             additional_genesis_test=True,original_query_count=count,head_roots=[c.root().hex() for c in job.cuts])
    if receipt:
        actual,secs=detached(cfg,epoch_rows,wire([b'SpCold01',receipt,job.original.signed,proofs]))
        require(actual==[signed,gold],'fresh stock batch certificate did not validate original historic answers')
        out.update(receipt_bytes=len(receipt),receipt_sha256=sha256(receipt).hexdigest(),stock_batch_wall_s=secs,
                   genuine_batch_answer_sha256=sha256(encode(actual)).hexdigest())
        old_dir=old_source.AREA/(case+str(n))
        fq_dir=frequency.AREA/(case+str(n))
        if (old_dir/'receipt').exists() and (fq_dir/'receipt').exists() and n==16:
            old_job=old_source.prepare(case,n);old_arch=old_read.ServiceArchive(old_job)
            old_dir=old_source.AREA/(case+str(n))
            require(old_source.stock_journal(old_dir/'receipt')==old_job.expected,'missing true backward control')
            old_cert=(old_dir/'receipt').read_bytes()
            fq=frequency.prepare(case,n);fq_file=frequency.AREA/(case+str(n))/'receipt'
            from ct_semantic_index import verified_journal
            require(verified_journal(source.HOST,frequency.IMAGE.read_text().strip(),fq_file)==fq.expected,'missing true frequency control')
            fq_cert=fq_file.read_bytes()
            compressed={kind:best_transport(r)[0] for kind,r in [('new',receipt),('old',old_cert),('fq',fq_cert)]}
            concise=signed_prefix(job.original.trust.origin,job.original.signed,raw,n,job.original.notes,digest_only=True)
            older=json.loads((old_dir/'queries.json').read_bytes())['matched']
            results=[]
            with closing(SourceValues(job.original.archive,existing=True)) as store:
                for q,prior in zip(hot_queries,older,strict=True):
                    ours=api.evidence(job,arch,raw,q)
                    ordinary,positions=old_arch.prove(old_job,q,raw)
                    freq,expected=frequency_proof(fq,store,[*q,False])
                    check=api.read(journal,q,ours)
                    require([[p,b] for p,b in check]==expected and positions==[p for p,_ in check] and
                            len(check)==prior['returned'] and q[1]==prior['end'],'different original comparison workload')
                    row={'end':q[1],'records':len(check),'raw_only_replay':prior['raw_replay'],'old_ordered':prior['old_ordered']}
                    for mode,sig in [('full',job.original.signed),('compact',concise)]:
                        suffix=b'01' if mode=='full' else b'02'
                        paid,summary=rate(b'SpCold'+suffix,receipt,sig,ours,compressed['new'])
                        agree,wall=detached(cfg,[q],paid)
                        require(agree==[signed,[expected]],'changed genuine body on untrusted compact transport')
                        summary['fresh_wall_s']=wall
                        _,old_cost=rate(b'Rdcold'+suffix,old_cert,sig,ordinary,compressed['old'])
                        _,fq_cost=rate(b'FQcold'+suffix,fq_cert,sig,freq,compressed['fq'])
                        require((old_cost['complete'],fq_cost['complete'])==(prior[mode]['bytes'],prior[mode]['frequency_matched']['bytes']),
                                'old matched source changed')
                        row[mode]={'batch_spine':summary,'backward':old_cost,'frequency':fq_cost}
                    results.append(row)
            out['matched_complete']=results
        else:
            # The other genuine guest image is already registered on Sabre16. This control
            # tests image binding and supplies no missing same-scope cost for a larger case.
            old_cert=(old_source.AREA/'sabre16'/'receipt').read_bytes()
            from check_version_page_service import load
            sampled=load('go49152' if case=='go' else 'sabre')[3]
            require(sampled.at(n).root==raw.root(),"different original prefix for the signature path")
            concise=signed_prefix(job.original.trust.origin,job.original.signed,sampled,n,job.original.notes,digest_only=True)
            compressed=best_transport(receipt)[0]
            costs=[]
            for q in hot_queries:
                proof=api.evidence(job,arch,raw,q)
                actual=api.read(journal,q,proof)
                pkt,cost=rate(b'SpCold02',receipt,concise,proof,compressed)
                checked,elapsed=detached(cfg,[q],pkt)
                require(checked==[signed,[[[p,b] for p,b in actual]]],"different actual signed historical byte result")
                costs.append(dict(end=q[1],returned=len(actual),compact=cost,fresh_wall_s=elapsed))
            out['complete_hot_by_issuance']=costs
        q,p=sample;rejections={}
        for key in ('old-raw-pin','held-spine-root','wrong-epoch','older-radix-receipt','original-parent-as-index','source-image',
                    'old-clock-path','spine-hop','posting-body','original-bytes','original-membership','outside-window','raw-signer'):
            req,ev,signature,local=deepcopy(q),deepcopy(p),deepcopy(job.original.signed),deepcopy(cfg);cert=receipt
            if key=='old-raw-pin':req[2]=bytes(32)
            elif key=='held-spine-root':req[-1]=bytes(32)
            elif key=='wrong-epoch':req[0]=0
            elif key=='older-radix-receipt':cert=old_cert
            elif key=='original-parent-as-index':cert=job.original.parent.read_bytes()
            elif key=='source-image':local[0]=list(local[0]);local[0][3]=bytes(32)
            elif key=='old-clock-path':ev[1]+=bytes(32)
            elif key=='spine-hop':ev[2][0][0][2]=ev[2][0][0][2][1:]
            elif key=='posting-body':ev[2][0][0][1][-1]=bytes(32)
            elif key=='original-bytes':ev[2][1][0]+=b'!'
            elif key=='original-membership':ev[2][2]+=bytes(32)
            elif key=='outside-window':req[4]=req[5]
            elif case=='sabre':signature[0]['timestamp']+=1
            else:signature[0]=bytes((signature[0][0]^1,))+signature[0][1:]
            rejections[key]=detached(local,[req],wire([b'SpCold01',cert,signature,[ev]]),bad=True)
        out['rejections']=rejections
    (folder/'queries.json').write_text(json.dumps(out,indent=2)+'\n')
    print(case,n,receipt is not None,count,[(r['end'],r['compact']['batch_spine']['complete']) for r in out.get('matched_complete',())],flush=True)


if __name__=='__main__':
    p=ArgumentParser(description=__doc__);p.add_argument('case',choices=('sabre','go'));p.add_argument('n',type=int)
    opts=p.parse_args();verify(opts.case,opts.n)
