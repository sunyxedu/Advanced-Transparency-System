"""Exercise sparse recursive production, independent original queries, and failed historical substitutions."""

import argparse
from copy import deepcopy
from dataclasses import replace
import fcntl
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from build_frequency_bank_step import AREA,ID,PROGRAM
from check_frequency_bank_source import detached as read_full,saved
from check_ordered_catalog_cut_source import stock
from check_signed_native_hard import raw_sides
from ct_semantic_index import verified_journal
from external_prefix_caps import decode,encode
import frequency_bank_source as full
import frequency_bank_step as step
from incidence_query import serve
from multihead_repair_receiver import best_transport
from ordered_catalog_cold_crossover import best
from original_extension_indexes import build_case
from packed_digit_runs import require
from rfc_catalog_query import inclusion_path
import shared_window_genesis_head as signed_head


def pair(trace,a,b):
    source=full.AREA/'sabre16'/'receipt' if a==2 else AREA/'sabre16-56'/'receipt'
    return step.build(trace,a,b,source,migration=a==2)


def prefix_folder(trace,a,b):
    folder=AREA/f'sabre{trace.views[a-1].size}-{trace.views[b-1].size}'
    folder.mkdir(parents=True,exist_ok=True)
    return folder


def run_interval(trace,a,b,threads):
    v=pair(trace,a,b);folder=prefix_folder(trace,a,b)
    stream,after=folder/'input',folder/'journal'
    stream.write_bytes(v.data);(folder/'expected').write_bytes(v.expected)
    measured=stock(['execute',PROGRAM,stream,after,v.old,v.source],folder,'checked-execute',threads)
    require(after.read_bytes()==v.expected and len(v.expected)==340,'wrong authenticated history clock or native state')
    full_tape,whole,original=step.full_baseline(trace,b)
    whole_in=folder/'full.input';whole_in.write_bytes(full_tape)
    base=stock(['execute',full.PROGRAM,whole_in,folder/'full.journal',original],folder,'checked-full',threads)
    require((folder/'full.journal').read_bytes()==whole,'mismatch to identical original regular baseline')
    failures=[]
    def bad(name,data,parents=None):
        target=folder/('bad-'+name);target.write_bytes(data)
        stock(['execute',PROGRAM,target,folder/(name+'.rejected'),*(parents if parents is not None else (v.old,v.source))],
              folder,'reject-'+name,threads,success=False)
        failures.append(name)
    for k,where in v.offsets.items():
        if k in ('existing_begin','existing_end') or (a==2 and k=='self_id'):continue
        data=bytearray(v.data);data[where]^=1
        bad(k,bytes(data))
    if 'existing_begin' in v.offsets:
        bad('known-key-claimed-as-birth',v.data[:v.offsets['existing_begin']]+b'\0'+v.data[v.offsets['existing_end']:])
    bad('absent-prior-assumption',v.data,[v.source]);bad('absent-carry-assumption',v.data,[v.old])
    bad('trailing-material',v.data+b'!')
    bad('truncated-cut',v.data[:-1])
    if a==2:
        # A bootstrap can announce any dynamic self field. It acquires meaning
        # only through the receiver's equality check against its installed ID.
        changed=bytearray(v.data);changed[8]^=1
        f=folder/'unregistered-self.input';f.write_bytes(changed)
        out=folder/'unregistered-self.executed'
        stock(['execute',PROGRAM,f,out,v.old,v.source],folder,'unregistered-self',threads)
        cmp=bytearray(v.expected);cmp[8]^=1
        require(out.read_bytes()==bytes(cmp),'unexpected foreign self field')
        try:step.pin_journal(out.read_bytes(),trace.reference.original.trust)
        except ValueError:failures.append('foreign-bootstrap-self-refused-by-installer')
        else:raise ValueError('unregistered self image was trusted')
    summary=dict(before=a,after=b,old_raw=trace.views[a-1].size,new_raw=trace.views[b-1].size,
                 old_keys=trace.views[a-1].pin.keys,old_postings=trace.views[a-1].pin.occurrences,
                 ticket_image=ID.read_text().strip(),prior_sha256=sha256(v.old.read_bytes()).hexdigest(),
                 source_sha256=sha256(v.source.read_bytes()).hexdigest(),prior_receipt_bytes=v.old.stat().st_size,
                 source_receipt_bytes=v.source.stat().st_size,public_journal_bytes=len(v.expected),
                 journal_sha256=sha256(v.expected).hexdigest(),private_input_bytes=len(v.data),
                 cold_producer_input_including_both_receipts=len(v.data)+v.old.stat().st_size+v.source.stat().st_size,
                 prior_public_journal=len(v.old_journal),old_raw_peak_words=v.raw_peaks,
                 explicit_old_issue_peak_words=v.history_peaks,updates=v.frames,stats=measured,
                 full_private_input=len(full_tape),full_public_journal=len(whole),full_stats=base,negative=failures)
    saved(folder/'execution.json',summary)
    print(folder.name,measured['user_cycles'],base['user_cycles'],len(v.data),len(full_tape),len(failures),flush=True)
    return summary


def prove_one(trace,threads):
    v=pair(trace,2,3);folder=prefix_folder(trace,2,3)
    require((folder/'journal').read_bytes()==v.expected and (folder/'input').read_bytes()==v.data,'execute the genuine step first')
    target=folder/'receipt';pending=folder/'receipt.pending'
    with (folder/'proof.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if not target.exists():
            if not pending.exists():
                job=stock(['prove',PROGRAM,folder/'input',pending,'succinct',v.old,v.source],folder,'prove',threads)
                saved(folder/'proof.json',job)
            require(verified_journal(step.HOST,ID.read_text().strip(),pending)==v.expected,'unresolved or incorrect pending receipt')
            pending.replace(target)
        require(verified_journal(step.HOST,ID.read_text().strip(),target)==v.expected,'invalid published step receipt')


def independent(questions,packet,*,compressed=False,accept=True):
    with TemporaryDirectory() as tmp:
        q=Path(tmp)/'questions';q.write_bytes(encode(questions))
        cmd=[sys.executable,Path(step.__file__).resolve(),'sabre',q]
        if compressed:cmd.append('--transport')
        proc=subprocess.run(cmd,input=packet if compressed else encode(packet),capture_output=True)
    require((proc.returncode==0)==accept,'wrong detached result '+proc.stderr.decode(errors='replace')[-500:])
    return decode(proc.stdout) if accept else None


def historical(trace,e=3):
    reference=trace.reference
    seal=AREA/'sabre16-56'/'receipt'
    root=verified_journal(step.HOST,ID.read_text().strip(),seal)
    n,view,h=step.pin_journal(root,reference.original.trust)
    require(n==e and view==trace.views[e-1] and h==trace.history.at(e).root,'wrong held root')
    db=build_case('sabre',464)
    def link(size):
        return signed_head.prove(reference.original.trust.origin,reference.original.signed,db.tree,size,reference.original.notes,digest_only=True)
    signature=link(view.size)
    ext,_=signed_head.read_digest(reference.original.trust.origin,view.size,view.raw,signature,reference.original.notes)
    certificate=seal.read_bytes()
    qs,opens,answers=[],[],[]
    examples={}
    for i in range(1,e+1):
        old=trace.views[i-1];t=old.size
        history=b''.join(inclusion_path(trace.history.at(e),i-1)) if i<e else b''
        candidates=[(k,ps) for k,ps in reference.original.names.items() if ps[0]<view.size]
        hot=max(candidates,key=lambda c:sum(p<t for p in c[1]))[0]
        for k in [*sorted(k for k,_ in candidates),b'!!sparse-absent!!']:
            for lo,hi in [(0,t),(max(0,t//2),t),(t,t)]:
                for latest in (False,True):
                    strict=lo!=hi
                    proof,ps=serve(trace.owner,reference.snapshots[i-1],t,k,lo,hi,latest=latest)
                    expected=[p for p in reference.original.names.get(k,()) if lo<=p<hi]
                    if latest:expected=expected[-1:]
                    require(expected==ps,'different raw results at true original cutoff')
                    bodies=[reference.records[p] for p in ps]
                    raw=raw_sides(SimpleNamespace(n=t,root=old.raw,subroot=trace.raw.at(t).subroot),ps,reference.records) if ps and strict else b''
                    q=[i,t,old.raw,k,lo,hi,latest,strict,old.pin.fields()]
                    op=[old.wire() if i<e else None,history,proof,bodies,raw]
                    answer=[[p,b] for p,b in zip(ps,bodies,strict=True)]
                    qs.append(q);opens.append(op);answers.append(answer)
                    if lo==0 and strict and latest and (k==hot or k==b'!!sparse-absent!!'):
                        examples[(i,'latest' if k==hot else 'absent')]=q,op,answer
    require(independent(qs,[b'FQsrvc01',certificate,signature,opens])==[ext,answers],'incorrect historical raw or absence')
    packed=best_transport(certificate)[0]
    full_cache={}
    prices={}
    for (i,label),(q,op,answer) in examples.items():
        frame,codec=best([b'FQsrvc01',certificate,signature,[op]],packed)
        require(independent([q],frame,compressed=True)==[ext,[answer]],'incorrect transported historic answer')
        comparators={}
        for size in [16,464]:
            if q[1]>size:continue
            if size not in full_cache:
                old_proof=(full.AREA/f'sabre{size}'/'receipt').read_bytes()
                full_cache[size]=(old_proof,best_transport(old_proof)[0],link(size))
            other,compact,other_link=full_cache[size]
            full_frame,_=best([b'FQcold02',other,other_link,[[op[2],op[3],op[4]]]],compact)
            require(read_full('sabre',[q],full_frame,compressed=True)==[ext,[answer]],'genuine older-directory control mismatch')
            comparators[str(size)]=len(full_frame)
        prices[f'{q[1]}-{label}']=dict(bytes=len(frame),codec=codec,history_entry_bytes=len(op[0] or b''),
            history_hashes=len(op[1])//32,raw_membership_words=len(op[4])//32,raw_answer_bytes=sum(len(b) for _,b in answer),
            complete_existing_genesis_receipt_controls=comparators)
    q,opening,_=examples[1,'latest']
    rejected=[]
    for name in ('old-entry','history-path','date','held-frequency','raw-signature','signed-frontier','posting','record','raw-path','old-seed-as-step'):
        request,op,sg,cert=deepcopy(q),deepcopy(opening),deepcopy(signature),certificate
        if name=='old-entry': op[0]=op[0][:-1]+bytes([op[0][-1]^1])
        elif name=='history-path':op[1]=op[1][:-1]+bytes([op[1][-1]^1])
        elif name=='date':request[0]+=1
        elif name=='held-frequency':request[-1][-1]=bytes(32)
        elif name=='raw-signature':sg[0][3]=sg[0][3][:-1]+bytes([sg[0][3][-1]^1])
        elif name=='signed-frontier':sg[1]=sg[1][:-1]+bytes([sg[1][-1]^1])
        elif name=='posting':op[2]=op[2][:-1]
        elif name=='record':op[3][0]+=b'X'
        elif name=='raw-path':op[4]+=bytes(32)
        else:cert=(full.AREA/'sabre16'/'receipt').read_bytes()
        independent([request],[b'FQsrvc01',cert,sg,[op]],accept=False);rejected.append(name)
    report=dict(receipt_sha256=sha256(certificate).hexdigest(),receipt_bytes=len(certificate),journal_sha256=sha256(root).hexdigest(),
                resolved_source_and_self_image=ID.read_text().strip(),signed_operator_size=ext,queries=len(qs),terminal=view.size,
                historical_clock=h.hex(),old_issued_native_seals=[v.pin.seal('frequency').hex() for v in trace.views[:e]],
                answer_sha256=sha256(encode(answers)).hexdigest(),cold=prices,negative=rejected)
    try:step.pin_journal(root,replace(reference.original.trust,initial=bytes(32)))
    except ValueError:report['wrong_registered_genesis_rejected']=True
    else:raise ValueError('unregistered mapper genesis accepted')
    saved(AREA/'sabre16-56'/'historical.json',report)
    print('historical',len(qs),{k:v['bytes'] for k,v in prices.items()},flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['seed','prove','history','continue'])
    p.add_argument('--threads',type=int,default=4)
    a=p.parse_args();trace=step.capture()
    if a.action=='seed':run_interval(trace,2,3,a.threads)
    elif a.action=='prove':prove_one(trace,a.threads)
    elif a.action=='history':historical(trace)
    else:
        sequential=run_interval(trace,3,4,a.threads)
        fused=run_interval(trace,2,4,a.threads)
        require(sequential['journal_sha256']==fused['journal_sha256'] and
                (AREA/'sabre56-128'/'journal').read_bytes()==(AREA/'sabre16-128'/'journal').read_bytes(),
                'same original history produced unequal recursive and fused clocks')
