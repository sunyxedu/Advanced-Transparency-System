"""Execute, prove, and independently query the registered frequency-bank source."""

import argparse
from bisect import bisect_left
from contextlib import closing
from copy import deepcopy
import fcntl
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from build_ordered_catalog_cut_source import AREA as CUT
from check_ordered_catalog_cut_source import stock
from check_ordered_catalog_source import AREA as OLD,HOST
from check_signed_native_hard import raw_sides
from ct_semantic_index import verified_journal
from external_prefix_caps import decode,encode
import frequency_bank_source as source
from incidence_query import read,serve
from multihead_repair_receiver import best_transport
from ordered_catalog_cold_crossover import best,unpack
from packed_digit_runs import require
from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory
import shared_window_genesis_head as compact_head
from vindex_external_audit import SourceValues


def saved(path,value):
    path.write_text(json.dumps(value,indent=2)+'\n')


def controls(case,n):
    matched=CUT/(case+str(n))/'execution.json'
    old=json.loads(matched.read_bytes())['summary']
    result={kind:{k:v[k] for k in ('user_cycles','segments')} for kind,v in old.items()}
    bank=Path('tmp/flat-sorted-source-2026-11-22')/(case+str(n))
    if (bank/'probe.json').exists():
        probe=json.loads((bank/'probe.json').read_bytes())
        checked=json.loads((bank/'verify.json').read_bytes())
        require(probe['end']==n and all(probe[k]==checked[k] for k in ('case','end','image','cuts','catalogue_root')),
                'different historical B+ control')
        log=bank/('prove.log' if (bank/'prove.log').exists() else 'probe.log')
        raw=log.read_text()
        require(int(re.search(r'user_cycles=(\d+)',raw).group(1))==probe['user_cycles'],'different measured B+ execution')
        segments=int(re.search(r'segments=(\d+)',raw).group(1))
        result['B+']={'user_cycles':probe['user_cycles'],'segments':segments,'receipt_bytes':checked['receipt_bytes'],
                      'postings':probe['opened_occurrences'],'input_bytes':probe['input_bytes'],'parent_roles':'original BI and BG2'}
    return result


def execute(case,n,threads,negative):
    job=source.prepare(case,n)
    folder=source.AREA/(case+str(n));folder.mkdir(exist_ok=True,parents=True)
    input_path=folder/'input'
    input_path.write_bytes(job.job)
    (folder/'expected').write_bytes(job.expected)
    stats=stock(['execute',source.PROGRAM,input_path,folder/'journal',job.original.parent],folder,'execute',threads)
    require((folder/'journal').read_bytes()==job.expected,'stock guest did not compute every exact reference root')
    views,size=source.read_journal(job.expected,job.original.trust,job.original.signed,job.original.notes)
    require([v[2] for v in views]==[s.pin for s in job.snapshots],'wrong authorized application release')
    bad=[]
    if negative:
        tests={}
        for k,pos in dict(job.slots,parent_image=8,parent_journal=52).items():
            data=bytearray(job.job)
            if k=='second_index':
                data[pos:pos+4]=data[pos-4:pos]
            else:
                data[pos]^=1
            tests[k]=bytes(data)
        tests['trailing']=job.job+b'X'
        tests['incomplete']=job.job[:-1]
        for k,value in tests.items():
            p=folder/('bad-'+k);p.write_bytes(value)
            stock(['execute',source.PROGRAM,p,folder/(k+'.rejected'),job.original.parent],folder,'reject-'+k,threads,success=False)
            bad.append(k)
        stock(['execute',source.PROGRAM,input_path,folder/'missing-parent.rejected'],folder,'reject-no-source',threads,success=False)
        bad.append('missing-source-assumption')
    report=dict(case=case,size=n,image=source.IMAGE.read_text().strip(),issued=len(views),input_bytes=len(job.job),
                journal_bytes=len(job.expected),journal_sha256=sha256(job.expected).hexdigest(),raw_bytes=sum(map(len,job.records)),
                original_signed_size=size,parent_bytes=job.original.parent.stat().st_size,stats=stats,stages=job.stages,
                controls=controls(case,n),negative_executions=bad)
    saved(folder/'execution.json',report)
    print(folder.name,json.dumps({k:report[k] for k in ('input_bytes','stats','controls','negative_executions')}),flush=True)


def evidence(job,store,question):
    e,n,root,k,lo,hi,last,strict=question
    snap=job.snapshots[e-1]
    q,positions=serve(job.owner,snap,n,k,lo,hi,latest=last)
    ps=job.original.names.get(k,[])
    expected=ps[bisect_left(ps,lo):bisect_left(ps,hi)]
    if last:
        expected=expected[-1:]
    require(positions==expected and (n,root)==(job.dates[e-1],job.raw_roots[e-1]),'wrong reference raw answer')
    bodies=[job.records[p] for p in positions]
    sides=raw_sides(SimpleNamespace(n=n,root=root,subroot=store.subroot),positions,job.records) if positions and strict else b''
    require(read(snap.pin,'frequency',n,k,lo,hi,q,bodies,latest=last)==list(zip(positions,bodies,strict=True)),'local wrong historical answer')
    return [q,bodies,sides],[[p,b] for p,b in zip(positions,bodies,strict=True)]


def detached(case,qs,packet,*,accept=True,compressed=False):
    with TemporaryDirectory() as directory:
        request=Path(directory)/'queries'
        request.write_bytes(encode(qs))
        command=[sys.executable,Path(source.__file__).resolve(),case,request]
        if compressed:
            command.append('--transport')
        output=subprocess.run(command,input=packet if compressed else encode(packet),capture_output=True)
    require((output.returncode==0)==accept,'unexpected detached verdict '+output.stderr.decode(errors='replace')[-500:])
    return decode(output.stdout) if accept else None


def prove(job,folder,threads):
    require((folder/'journal').read_bytes()==job.expected,'first run stock execution')
    path=folder/'receipt'
    pending=folder/'receipt.pending'
    with (folder/'proof.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if path.exists():
            require(verified_journal(HOST,source.IMAGE.read_text().strip(),path)==job.expected,'existing receipt mismatch')
            return
        if not pending.exists():
            stats=stock(['prove',source.PROGRAM,folder/'input',pending,'succinct',job.original.parent],folder,'prove',threads)
            saved(folder/'proof.json',stats)
        require(verified_journal(HOST,source.IMAGE.read_text().strip(),pending)==job.expected,'unresolved or invalid source proof')
        pending.replace(path)


def verify(case,n,threads,generate):
    job=source.prepare(case,n)
    folder=source.AREA/(case+str(n))
    if generate:
        prove(job,folder,threads)
    path=folder/'receipt'
    image=source.IMAGE.read_text().strip()
    public=verified_journal(HOST,image,path)
    require(public==job.expected,'wrong entire public statement')
    _,signed_size=source.read_journal(public,job.original.trust,job.original.signed,job.original.notes)
    certificate=path.read_bytes()
    public_q,material,gold=[],[],[]
    sample=None
    with closing(SourceValues(job.original.archive,existing=True)) as store:
        for e,(end,root) in enumerate(zip(job.dates,job.raw_roots,strict=True),1):
            for k in [*sorted(job.original.names),b'!!frequency-never-present!!']:
                windows=((a,b) for a in range(end+1) for b in range(a,end+1)) if n<=16 else [(0,end),(end//2,end),(end,end)]
                for a,b in windows:
                    for last in (False,True):
                        question=[e,end,root,k,a,b,last,(a+b+int(last))%2==0]
                        opening,hits=evidence(job,store,question)
                        public_q.append(question);material.append(opening);gold.append(hits)
                        if sample is None and hits and question[-1]:
                            sample=question,opening,hits
    packet=[b'FQcold01',certificate,job.original.signed,material]
    require(detached(case,public_q,packet)==[signed_size,gold],'an independently read complete historical answer differs')
    q,op,_=sample
    wire=[b'FQcold01',certificate,job.original.signed,[op]]
    rejected=[]
    for bad in ['raw-pin','ordinal','snapshot','original-signature','returned-original','posting-path','raw-membership','parent-as-directory']:
        altered_q,altered=deepcopy(q),deepcopy(wire)
        if bad=='raw-pin': altered_q[2]=bytes(32)
        elif bad=='ordinal': altered_q[0]=0
        elif bad=='snapshot':
            held=job.snapshots[q[0]-1].pin.fields()
            held[-1]=bytes(32)
            altered_q.append(held)
        elif bad=='original-signature':
            if isinstance(altered[2][0],dict): altered[2][0]['tree_size']+=1
            else: altered[2][0]=bytes(altered[2][0])+b'!'
        elif bad=='returned-original': altered[3][0][1][0]+=b'!'
        elif bad=='posting-path': altered[3][0][0]=altered[3][0][0][:-1]
        elif bad=='raw-membership': altered[3][0][2]+=bytes(32)
        else: altered[1]=job.original.parent.read_bytes()
        detached(case,[altered_q],altered,accept=False)
        rejected.append(bad)
    bad_id=(bytes([int(image[:2],16)^1])+bytes.fromhex(image[2:])).hex()
    stock(['verify',bad_id,path,folder/'wrong-image.out'],folder,'wrong-image',threads,success=False)
    (folder/'example.request').write_bytes(encode([q]))
    (folder/'example.packet').write_bytes(encode(wire))
    matched=[]
    legacy=OLD/(case+str(n))/'verified.json'
    if legacy.exists() and n==16:
        prior=json.loads(legacy.read_bytes())
        packed=best_transport(certificate)[0]
        tree=Directory(TreeHash,True)
        for body in job.records:
            tree.append_leaf(TreeHash.leaf(body))
        concise=compact_head.prove(job.original.trust.origin,job.original.signed,tree,n,job.original.notes,digest_only=True)
        with closing(SourceValues(job.original.archive,existing=True)) as store:
            for priced in prior['matched_issuances']:
                e=priced['epoch'];t=job.dates[e-1]
                k=max(sorted(job.original.names),key=lambda name:bisect_left(job.original.names[name],t))
                question=[e,t,job.raw_roots[e-1],k,0,t,False,False]
                opening,hits=evidence(job,store,question)
                require(len(hits)==priced['returned'],'different direct raw query')
                obj=[b'FQcold01',certificate,job.original.signed,[opening]]
                frame,codec=best(obj,packed)
                require(detached(case,[question],frame,compressed=True)==[signed_size,[hits]],'compressed cold query mismatch')
                compact,c_codec=best([b'FQcold02',certificate,concise,[opening]],packed)
                require(detached(case,question[:7],compact,compressed=True)==[signed_size,[hits]],'compact cold query mismatch')
                matched.append(dict(end=t,returned=len(hits),frequency_bytes=len(frame),codec=codec,
                                    compact_external_frequency_bytes=len(compact),compact_codec=c_codec,
                                    raw_replay_bytes=priced['raw_replay_bytes'],prior_ordered_bytes=min(priced['cold_compression'].values())))
    report=dict(image=image,receipt_bytes=len(certificate),receipt_sha256=sha256(certificate).hexdigest(),
                original_parent_sha256=sha256(job.original.parent.read_bytes()).hexdigest(),
                journal_sha256=sha256(public).hexdigest(),operator_signed_size=signed_size,queries=len(public_q),
                raw_membership_queries=sum(q[-1] for q in public_q),query_answer_sha256=sha256(encode(gold)).hexdigest(),
                rejected_queries=rejected,rejected_image=bad_id,matched=matched)
    saved(folder/'verified.json',report)
    print(folder.name,json.dumps(report),flush=True)


def screen():
    job=source.prepare('sabre',464)
    folder=source.AREA/'sabre464'
    require((folder/'journal').read_bytes()==job.expected,'missing matched execution')
    previous=CUT/'sabre464'/'crossover'
    results=[]
    with closing(SourceValues(job.original.archive,existing=True)) as store:
        for path in sorted(previous.glob('*/query')):
            q=decode(path.read_bytes())
            ref=json.loads((path.parent/'verified.json').read_bytes())
            obj=unpack((path.parent/'legacy.wire').read_bytes())
            link=obj[2]
            views,signed=source.read_journal(job.expected,job.original.trust,link,job.original.notes,compact=True)
            require((q[1],q[2])==views[q[0]-1][:2],'wrong genuinely requested issuance')
            opening,answers=evidence(job,store,[*q,False])
            require(sha256(encode([signed,answers])).hexdigest()==ref['answer_sha256'],'different source or actual raw answers')
            part,codec=best_transport([b'FQcold02',link,[opening]])
            suffix=len(part)+8
            alternatives={'raw':ref['raw_replay_bytes'],'CARRY':ref['bare_carry_bytes'],'B+':ref['bplus_bytes'],
                          'complete-ordered':ref['legacy']['bytes'],'cut-ordered':ref['cut']['bytes']}
            results.append(dict(label=path.parent.name,question_bytes=len(encode(q)),answer_rows=len(answers),
                                answer_sha256=ref['answer_sha256'],suffix_and_split=suffix,codec=codec,controls=alternatives,
                                largest_compressed_receipt_to_strictly_beat={k:cost-suffix-1 for k,cost in alternatives.items()}))
    archival=folder/'break-even.json'
    if archival.exists():
        require(json.loads(archival.read_bytes())==results,'different already frozen pre-proof comparison')
    else:
        saved(archival,results)
    print(json.dumps(results),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['execute','prove','verify','screen'])
    p.add_argument('case',choices=['go','sabre'])
    p.add_argument('size',type=int)
    p.add_argument('--threads',type=int,default=4)
    p.add_argument('--negative',action='store_true')
    a=p.parse_args()
    if a.action=='execute':
        execute(a.case,a.size,a.threads,a.negative)
    elif a.action=='screen':
        require((a.case,a.size)==('sabre',464),'screen refers to matched Sabre464 cohorts')
        screen()
    else:
        verify(a.case,a.size,a.threads,a.action=='prove')
