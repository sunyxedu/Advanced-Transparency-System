"""Verify the original raw answers under the emitted backward row and issuance history roots."""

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

import backward_radix_read as api
import backward_radix_source as source
from check_causal_cochange_origin import public
from check_frequency_bank_source import evidence as bank_opening
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode,decode
import frequency_bank_source as bank
from multihead_repair_receiver import best_transport
from ordered_catalog_cold_crossover import best
from packed_digit_runs import require
from public_repair_service import wire
from rank_page_cover import Directory
from shared_window_genesis_head import prove as signed_prefix
from vindex_external_audit import SourceValues


def detached(case,questions,packet,*,reject=False):
    _,trust,_,_,notes=public(case)
    config=[astuple(trust),str(source.HOST),str(Path(notes).resolve()),source.IMAGE.read_text().strip()]
    with TemporaryDirectory() as tmp:
        q=Path(tmp)/'questions';q.write_bytes(encode(questions))
        cfg=Path(tmp)/'trust';cfg.write_bytes(encode(config));t=perf_counter()
        r=subprocess.run([sys.executable,Path(api.__file__).resolve(),cfg,q],input=packet,cwd=tmp,capture_output=True)
    elapsed=perf_counter()-t
    if reject:
        require(r.returncode!=0,'accepted substituted origin, row or raw data')
        return r.stderr.decode(errors='replace').splitlines()[-1][:180]
    require(r.returncode==0,r.stderr.decode(errors='replace')[-1000:] if r.returncode else 'bad detached source')
    return decode(r.stdout),elapsed


def test(case,n):
    control=api.Archive()
    job=source.prepare(case,n,observe=control.observe)
    archive=api.ServiceArchive(job)
    folder=source.AREA/(case+str(n))
    require((folder/'journal').read_bytes()==job.expected,'different prior executed original role')
    certificate=None
    if (folder/'receipt').exists():
        certificate=(folder/'receipt').read_bytes()
        require(source.stock_journal(folder/'receipt')==job.expected,'unverified or unresolved published backward role')
    signed=source.bind(job.expected,job.original.trust,job.original.signed,job.original.notes)
    raw=Directory(TreeHash,True)
    for body in job.records:
        raw.append_leaf(TreeHash.leaf(body))
    questions=[];materials=[];all_hits=[];counts={};checks=0
    max_hops=0;singleton=None
    genesis=job.cuts[0]
    gq=[0,0,genesis.raw,b'!!genesis!!',0,0,False,[genesis.seq,genesis.slots,genesis.last]]
    opening,positions=archive.prove(job,gq,raw)
    require(not positions and not api.read(job.expected,gq,opening),'wrong source-authorized empty state')
    if certificate is not None:
        questions.append(gq);materials.append(opening);all_hits.append([])
    for cut in job.cuts[1:]:
        require(control.rows[cut.seq-1].root==cut.last and raw.at(cut.end).root==cut.raw,'different signed history cutoff')
        names=list(job.original.names)
        hot=max(sorted(names),key=lambda k:bisect_left(job.original.names[k],cut.end))
        if n>16:
            names=[hot,min(names),max(names)]
        for key in [*names,b'!!ats-not-present!!']:
            ar=job.original.names.get(key,())
            windows=([(a,b) for a in range(cut.end+1) for b in range(a,cut.end+1)] if n<=16 else
                     [(0,cut.end),(cut.end//4,cut.end//2),(cut.end//2,cut.end),(cut.end,cut.end)])
            for a,b in windows:
                for latest in (False,True):
                    q=[cut.index,cut.end,cut.raw,key,a,b,latest,[cut.seq,cut.slots,cut.last]]
                    proof,ps=archive.prove(job,q,raw)
                    expected=ar[bisect_left(ar,a):bisect_left(ar,b)]
                    if latest:expected=expected[-1:]
                    result=api.read(job.expected,q,proof)
                    require(ps==list(expected) and result==[(p,job.records[p]) for p in expected],
                            'wrong independent native range, latest, predecessor absence, or returned bytes')
                    independent,control_ps=control.prove(job,q,raw)
                    require(control_ps==ps and api.read(job.expected,q,independent)==result,'independent rank-window control disagrees')
                    checks+=1;max_hops=max(max_hops,len(proof[2][0][2]))
                    if certificate is not None:
                        questions.append(q);materials.append(proof)
                        all_hits.append([[p,v] for p,v in result])
                    if result and singleton is None and a==0 and latest:
                        singleton=q,proof
        q=[cut.index,cut.end,cut.raw,hot,0,cut.end,False]
        proof,ps=archive.prove(job,q,raw)
        ctrl,_=control.prove(job,q,raw)
        counts[cut.end]=[q,proof,len(ps),ctrl]
    report=dict(case=case,n=n,stock_sealed=certificate is not None,conditional_on_verified_original=certificate is None,
                independently_checked_rows=len(control.rows),genuine_issued_cuts=len(job.cuts)-1,
                history_query_count=checks,maximum_distinct_radix_rows_read=max_hops,source_signed_size=signed)
    report['additional_canonical_genesis_queries']=1
    if certificate:
        obj=[b'Rdcold01',certificate,job.original.signed,materials]
        packet=wire(obj);answer,wall=detached(case,questions,packet)
        require(answer==[signed,all_hits],'detached stock receipt or original signer returned different old answers')
        report.update(receipt_bytes=len(certificate),receipt_sha256=sha256(certificate).hexdigest(),
                      detached_batch_wall_s=wall,detached_batch_bytes=len(packet),answers_sha256=sha256(encode(answer)).hexdigest())
        prior=json.loads((Path('tmp/frequency-bank-source-2026-11-25')/(case+str(n))/'verified.json').read_bytes())['matched']
        compressed,receipt_codec=best_transport(certificate)
        bank_job=bank.prepare(case,n)
        bank_certificate=(bank.AREA/(case+str(n))/'receipt').read_bytes()
        bank_paid,bank_codec=best_transport(bank_certificate)
        concise=signed_prefix(job.original.trust.origin,job.original.signed,raw,n,job.original.notes,digest_only=True)
        price=[]
        for old in prior:
            q,op,returned,ctrl=counts[old['end']]
            require(returned==old['returned'],'different published hot query')
            row=dict(end=old['end'],returned=returned,raw_replay=old['raw_replay_bytes'],old_ordered=old['prior_ordered_bytes'],
                     frequency=old['frequency_bytes'],frequency_compact_link=old['compact_external_frequency_bytes'])
            for tag,signature,arm in ((b'Rdcold01',job.original.signed,'full'),(b'Rdcold02',concise,'compact')):
                part=[tag,certificate,signature,[op]]
                paid,codec=best(part,compressed)
                delivered,seconds=detached(case,[q],paid)
                require(delivered[0]==signed and len(delivered[1][0])==returned,'complete original workload changed')
                marginal,mcodec=best_transport([tag,signature,[op]])
                row[arm]=dict(bytes=len(paid),codec=codec,seconds=seconds,receipt=len(compressed),receipt_codec=receipt_codec,
                              standalone_suffix=len(marginal)+8,suffix_codec=mcodec,raw_side_digest_count=len(op[-1])//32)
                ctrl_packet,ctrl_codec=best([tag,certificate,signature,[ctrl]],compressed)
                ctrl_answer,ctrl_seconds=detached(case,[q],ctrl_packet)
                require(ctrl_answer==delivered,'different signed record answers in control')
                row[arm]['alternate_rank_window']=dict(bytes=len(ctrl_packet),codec=ctrl_codec,seconds=ctrl_seconds)
                with closing(SourceValues(bank_job.original.archive,existing=True)) as store:
                    bank_proof,bank_answer=bank_opening(bank_job,store,[*q,False])
                require(delivered==[signed,[bank_answer]],'different original hot-key answer from the stock bank')
                btag=b'FQcold02' if arm=='compact' else b'FQcold01'
                bs,bs_codec=best_transport([btag,signature,[bank_proof]])
                bank_message,bmc=best([btag,bank_certificate,signature,[bank_proof]],bank_paid)
                require(len(bank_message)==(row['frequency_compact_link'] if arm=='compact' else row['frequency']),
                        'changed prior full stock bank comparator')
                row[arm]['frequency_matched']=dict(bytes=len(bank_message),codec=bmc,uncompressed_receipt=len(bank_certificate),
                                                   receipt=len(bank_paid),receipt_codec=bank_codec,standalone_suffix=len(bs)+8,
                                                   suffix_codec=bs_codec)
            price.append(row)
        report['matched']=price
        q,op=singleton
        rejected={}
        for change in ('original-raw-pin','old-backward-head','registered-issuer','missing-archive-hop','posting-body','original-body','missing-raw-path','wrong-signature'):
            bad_q=deepcopy(q);bad=[b'Rdcold01',certificate,deepcopy(job.original.signed),[deepcopy(op)]];p=bad[3][0]
            if change=='original-raw-pin':bad_q[2]=bytes(32)
            elif change=='old-backward-head':bad_q[-1][-1]=bytes(32)
            elif change=='registered-issuer':bad[1]=job.original.parent.read_bytes()
            elif change=='missing-archive-hop':p[2][0][2]=p[2][0][2][1:]
            elif change=='posting-body':p[2][0][1][-1]=bytes(32)
            elif change=='original-body':p[3][0]+=b'!'
            elif change=='missing-raw-path':p[4]+=bytes(32)
            elif case=='sabre':bad[2][0]['timestamp']+=1
            else:bad[2][0]=bad[2][0][:-3]+b'XXX'
            rejected[change]=detached(case,[bad_q],wire(bad),reject=True)
        report['rejections']=rejected
    (folder/'queries.json').write_text(json.dumps(report,indent=2)+'\n')
    print(case,n,'issued',report['genuine_issued_cuts'],'queries',checks,'cross-checked rows',len(control.rows),
          'sealed',certificate is not None,'matched',[(a['end'],a['compact']['bytes']) for a in report.get('matched',())],flush=True)


if __name__=='__main__':
    p=ArgumentParser(description=__doc__);p.add_argument('case',choices=('sabre','go'));p.add_argument('n',type=int);o=p.parse_args()
    test(o.case,o.n)
