"""Produce and independently check stock fast-start receipts for a genuine historical ordered source."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import causal_cover_seed as seed
import causal_cover_source as causal
from check_covering_history import setup
from check_sorted_edit_source import execute,reject
import check_shared_window_service as original
import covering_history
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import flat_sorted_source as flat
from monotone_graph import Reader
from online_range_covers import OnlineRangeCovers
import shared_window_codec as codec


def inputs(a):
    s,m,_,covers=setup(a)
    folder=a.root/a.case/str(a.end)
    cv=(a.root/'cover-approved/covering_history.id').read_text().strip()
    original=Path('tmp/flat-sorted-source-2026-11-22')
    base=(original/'approved/flat_sorted_source.id').read_text().strip()
    parent=folder/a.parent/'receipt'
    journal=verified_journal(s.host,cv,parent)
    stream=causal.Stream(s,m,start=len(m.frames),stop=len(m.frames))
    wire,claim,state,refs=seed.make(bytes.fromhex(cv),bytes.fromhex(base),journal,covers,stream.writer.current)
    assert state==stream.states[-1] and (state,refs)==seed.parse(claim,bytes.fromhex(cv),bytes.fromhex(base),m.policy)
    assert list(seed.normalized(covers.bands))[:-1]==stream.closed_bands and state.catalogue==stream.catalogue.root()
    for kind in ('ordinary','grouped'):
        prior=verified_journal(s.host,s.images[kind],s.receipts[kind])
        flat.bind_authorities(kind,s.trust,s.images[kind],prior,m.policy,state.cut,refs,s.signature,s.notes)
    return s,m,covers,stream,folder,cv,base,parent,journal,wire,claim,state,refs


def prepare(a):
    s,m,c,stream,home,cv,base,parent,j,wire,claim,state,refs=inputs(a)
    dest=home/a.job
    dest.mkdir(exist_ok=True,parents=True)
    if (dest/'receipt').exists() and (dest/'input').read_bytes()!=wire:
        raise ValueError('changed inputs for a previously sealed bootstrap')
    (dest/'input').write_bytes(wire)
    (dest/'expected').write_bytes(claim)
    build=a.root/'causal-seed-approved'
    rows=len(c.rows)
    report=dict(host=str(s.host),binary=str(build/'causal_cover_seed.bin'),
                image=(build/'causal_cover_seed.id').read_text().strip(),cv_image=cv,base_image=base,
                assumptions=[str(parent)],original_cv_journal_bytes=len(j),input_bytes=len(wire),
                ordered_leaf_digest_bytes=32*rows,full_shape_ops_bytes=2*((max(0,2*rows-1)+7)//8),
                cover_descriptor_bytes=64*len(c.bands),original_cv_covers=len(c.bands),
                normalized_closed_covers=state.closed,raw_size=state.cut.size,postings=rows,
                signed_original_issuer_count=len(refs),catalogue=state.catalogue.hex(),history=state.history.hex(),
                live_root=state.cut.digest.hex(),shape_seal=state.shape.seal.hex(),live_window=state.shape.window,
                merged_initial_empty=len(c.bands)!=len(stream.bands),
                source_receipt_sha256=sha256(parent.read_bytes()).hexdigest())
    (dest/'job.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    return report


def verify(a):
    s,m,_,stream,home,cv,base,parent,_,wire,expected,state,refs=inputs(a)
    seed_id=(a.root/'causal-seed-approved/causal_cover_seed.id').read_text().strip()
    file=home/a.job/'receipt'
    journal=verified_journal(s.host,seed_id,file)
    assert journal==expected and seed.parse(journal,bytes.fromhex(cv),bytes.fromhex(base),m.policy)==(state,refs)
    for offset in (0,8,40,72):
        wrong=journal[:offset]+bytes([journal[offset]^1])+journal[offset+1:]
        reject(lambda:seed.parse(wrong,bytes.fromhex(cv),bytes.fromhex(base),m.policy))
    assert state==stream.states[-1]
    answers={}
    for kind in ('ordinary','grouped'):
        prior=verified_journal(s.host,s.images[kind],s.receipts[kind])
        old=flat.bind_authorities(kind,s.trust,s.images[kind],prior,m.policy,state.cut,refs,s.signature,s.notes)
        source=s.requests[kind]
        selected=sorted({0,len(source)-1,*range(0,len(source),max(1,len(source)//32))})
        req=[source[i] for i in selected]
        packet=covering_history.build(s,m,stream,kind,req)
        physical,_=codec.encode(packet)
        actual=covering_history.read(kind,(state.cut,state.closed+1,state.catalogue,old),req,codec.decode(physical),
                                     live_max=state.shape.window)
        assert list(actual)==original.wanted(s,req)
        answers[kind]=dict(requests=len(req),packet=len(physical),actual_values=sum(map(len,actual)))
    report=dict(pinned_seed_image=seed_id,bytes=len(file.read_bytes()),receipt_sha256=sha256(file.read_bytes()).hexdigest(),
                source_receipt_sha256=sha256(parent.read_bytes()).hexdigest(),journal_sha256=sha256(journal).hexdigest(),
                raw=state.cut.size,postings=state.cut.count,independent_online_state_equal=True,
                verified_original_roles=['ordinary','grouped'],seed_queries=answers,input_bytes=len(wire))
    control=home/'seed-comparator-genesis'
    if (control/'executed').is_file():
        meta=json.loads((control/'job.json').read_text())
        endorsed=(control/'executed').read_bytes()
        assert endorsed[:8]==b'CAclaim1' and causal.parse(endorsed,bytes.fromhex(meta['image']),m.policy)==(state,refs)
        report['matching_genesis_execution']={**json.loads((control/'execute-result.json').read_text()),
                                             'input_bytes':len((control/'input').read_bytes())}
    (home/a.job/'verified.json').write_text(json.dumps(report,sort_keys=True)+'\n')
    return report


def negative(a):
    s,m,c,_,home,_,_,parent,_,wire,_,_,_=inputs(a)
    r=Reader(wire)
    r.take(72)
    r.take(r.number(4))
    bands=r.at
    shape=bands+64*len(c.bands)
    changes={'wrong_parent_image':8,'wrong_base_image':40,'altered_first_cover':bands+15,
             'altered_final_cover_root':shape-1,'wrong_original_shape_seal':shape+71}
    if c.rows:
        changes['changed_ordered_leaf']=len(wire)-1
    dest=home/a.job
    meta=json.loads((dest/'job.json').read_text())
    env=dict(os.environ,RISC0_DEV_MODE='0',RAYON_NUM_THREADS='2',OMP_NUM_THREADS='2',
             RISC0_SERVER_PATH=str(Path('tmp/ct-semantic-vm-2026-11-18/sdk/r0vm').resolve()))
    rejected=[]
    with TemporaryDirectory(dir=dest) as temp:
        for name,i in changes.items():
            inp=Path(temp)/'input'
            inp.write_bytes(wire[:i]+bytes([wire[i]^1])+wire[i+1:])
            p=subprocess.run([s.host,'execute',meta['binary'],inp,Path(temp)/'output',parent],env=env,
                             stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
            assert p.returncode!=0,name
            rejected.append(name)
    tiny=[]
    for emitted in ((),(1,),(3,),(1,4),(4,1)):
        rows=[(k,2*p+1,TreeHash.leaf(bytes([p]))) for p,n in enumerate(emitted) for k in range(n)]
        covers=covering_history.Material(rows,6)
        table=seed.normalized(covers.bands)
        writer=OnlineRangeCovers()
        writer.publish(6,rows)
        assert [(v.size,v.count,v.digest) for v in table[:-1]]==[
            (c.head.size,c.head.count,c.head.digest) for c in writer.closed]
        assert table[-1].size==writer.current.head.size and table[-1].count==writer.current.head.count
        tiny.append(dict(per_mapped_row=emitted,normalized_closed=len(table)-1,lower=table[-1].lower,
                         first=table[-1].first))
    return dict(native_execute_rejected=rejected,host_calendar_edge_cases=tiny,policy=m.policy.hex())


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('prepare','execute','prove','verify','negative'))
    p.add_argument('case',choices=('go','sabre'))
    p.add_argument('end',type=int)
    p.add_argument('--job',default='causal-from-cv')
    p.add_argument('--parent',default='cover-existing')
    p.add_argument('--root',type=Path,default=Path('tmp/history-layout-2026-11-22'))
    p.add_argument('--threads',type=int,default=6)
    a=p.parse_args()
    print(json.dumps({'prepare':prepare,'execute':execute,'prove':execute,'verify':verify,'negative':negative}[a.action](a),
                     sort_keys=True))
