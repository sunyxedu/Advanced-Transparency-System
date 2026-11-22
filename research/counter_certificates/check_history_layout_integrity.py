"""Run adversarial historical-source inputs through the actual stock VM and independent range readers."""

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import subprocess

from ct_semantic_index import verified_journal
from packed_digit_runs import require
from rank_page_cover import split_size
import historical_layout_source as joint
import covering_history as cover
import causal_cover_source as causal
from check_sorted_edit_edges import config
from phase_range_cache import Retrospective
from pascal_packed_archive import Native
from snapshot_hash_archive import Head
from weighted_group_dictionary import branch


def run(root):
    a=SimpleNamespace(case='go',end=144,root=root)
    s,m,old=config(a)
    data=Retrospective([v.size for v in m.cuts[1:]],m.records)
    base=Path('tmp/flat-sorted-source-2026-11-22')
    image=bytes.fromhex((base/'approved/flat_sorted_source.id').read_text().strip())
    bh=verified_journal(s.host,image.hex(),base/'go144/receipt')
    final=sorted(old.terms)
    first=1
    ids=sorted(final.index((k,p)) for k,p,_ in m.records[0])
    future=next(i for i,(_,p) in enumerate(final) if p>=m.cuts[first].size)
    wrong=sorted([*ids[:-1],future])
    def node(indices):
        if len(indices)==1:
            k=final[indices[0]]
            return Native(1,old.terms[k],k,k)
        j=split_size(len(indices));a=node(indices[:j]);b=node(indices[j:])
        return Native(a.count+b.count,branch(a.count,a.digest,b.count,b.digest),a.first,b.last,a,b)
    forged=node(wrong)
    old_head=data.heads[first]
    data.heads[first]=Head(old_head.size,old_head.count,forged.digest,forged)
    tests=[]
    def trial(name,job,blob):
        d=root/'go/144'/job
        j=json.loads((d/'job.json').read_bytes())
        tests.append((name,j,blob))
    for name,mode in [('digest',0),('ordered',1)]:
        blob,_,_=joint.make(mode,s,m,old,data,[],base_claim=bh,base_image=image)
        trial(name+'-correct-count-future-substitution',name,blob)
    data.heads[first]=old_head
    covers=cover.Material([(k,p,old.raw_hashes[p]) for k,p in final],144)
    si=next(i for i,b in enumerate(covers.bands) if b.count==1)
    saved=covers.ranks[si]
    covers.ranks[si]=[next(i for i,(_,p) in enumerate(final) if p>=covers.bands[si].size)]
    blob,_=cover.make(0,s,m,old,covers,[],bootstrap=image,claim=bh)
    trial('static-cover-correct-size-future-substitution','cover-existing',blob)
    covers.ranks[si]=saved
    order=covers.order.copy()
    covers.order[:2]=[order[0],order[0]]
    blob,_=cover.make(0,s,m,old,covers,[],bootstrap=image,claim=bh)
    trial('repeated-chronological-ordinal','cover-existing',blob)
    covers.order=order
    prev=root/'go/144/causal-20/receipt'
    job=root/'go/144/live-native/job.json'
    if job.is_file() and prev.is_file():
        j=json.loads(job.read_bytes());img=bytes.fromhex(j['image'])
        old_claim=verified_journal(s.host,j['image'],prev)
        pubs=[(bytes.fromhex(s.images[k]),verified_journal(s.host,s.images[k],s.receipts[k])) for k in ('ordinary','grouped')]
        t=[v.size for v in m.cuts].index(20)
        stream=causal.Stream(s,m,start=t,stop=len(m.frames))
        events=stream.events.copy()
        i=next(i for i,e in enumerate(events) if e[0]==1)
        stream.events=events[:i]+events[i+1:]
        blob,_=causal.make(img,s,m,stream,t,len(m.frames),old_claim,pubs)
        trial('skipped-real-capacity-crossing','live-native',blob)
        stream.events=events.copy()
        i=next(i for i,e in enumerate(events) if b'SHside01' in e and len(e)-e.index(b'SHside01')>8)
        e=events[i];stream.events[i]=e[:-1]+bytes([e[-1]^1])
        blob,_=causal.make(img,s,m,stream,t,len(m.frames),old_claim,pubs)
        trial('same-data-edit-changed-shape-seal','live-native',blob)
    seeded=root/'go/144/renewed-from-seed'
    if (seeded/'receipt').is_file():
        valid=(seeded/'input').read_bytes()
        for label,offset in [('unapproved-cover-program',8+2*32),('wrong-original-index-authority',8+3*32)]:
            altered=bytearray(valid);altered[offset]^=1
            trial(label,'renewed-from-seed',bytes(altered))
    env=dict(os.environ,RISC0_DEV_MODE='0',RISC0_SERVER_PATH=str(Path('tmp/ct-semantic-vm-2026-11-18/sdk/r0vm').resolve()))
    out=[]
    with TemporaryDirectory() as tmp:
        for name,j,blob in tests:
            src=Path(tmp)/'input';src.write_bytes(blob)
            call=subprocess.run([s.host,'execute',j['binary'],src,Path(tmp)/'checked',*j['assumptions']],env=env,capture_output=True)
            require(call.returncode!=0 and b'guest' in (call.stdout+call.stderr).lower(),name+' was accepted')
            out.append(name)
    return out


if __name__=='__main__':
    root=Path('tmp/history-layout-2026-11-22')
    print(json.dumps(dict(native_rejections=run(root))))
