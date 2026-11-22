"""Test real chronological, missing-key, and current/old-window evidence against the original source."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from alphabetic_source import compact_claim
from check_extended_source_queries import questions
from check_mapper_ranges_extended import inventory,patterns
from check_sorted_edit_edges import config
from check_sorted_edit_source import execute,reject
import check_shared_window_service as original
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import raw_window_replay as replay
import shared_window_codec as codec
import shared_window_genesis_head as signed
import validity_source as source
from validity_history import History


def prepare(a):
    s,m,old=config(a)
    table=History([(k,p,old.raw_hashes[p]) for k,p in sorted(old.terms)],uniform=a.uniform)
    mode={'bh':0,'raw':1,'native':1,'relative':2}[a.authority]
    static=Path('tmp/flat-sorted-source-2026-11-22')
    base=(static/'approved/flat_sorted_source.id').read_text().strip()
    parents=[];priors=[];bh=None
    if mode==0:
        f=static/(a.case if a.end==128 else a.case+str(a.end))/'receipt'
        bh=verified_journal(s.host,base,f);parents.append(f)
    elif mode==1:
        if a.authority=='raw':
            _,_,_,_,_,f,_=inventory(a.case,a.end,Path('tmp/range-source-2026-11-22'))
            origins=[(s.trust.raw_image.hex(),f)]
        else:origins=[(s.images[k],s.receipts[k]) for k in ('ordinary','grouped')]
        for i,f in origins:
            priors.append((bytes.fromhex(i),verified_journal(s.host,i,f)));parents.append(f)
    data,claim=source.compile_input(mode,s,m,old,table,priors,bh=bh,bh_image=bytes.fromhex(base))
    dest=a.root/a.case/str(a.end)/a.job;dest.mkdir(parents=True,exist_ok=True)
    if (dest/'receipt').exists() and (dest/'input').read_bytes()!=data:raise ValueError('different genuine job')
    (dest/'input').write_bytes(data);(dest/'expected').write_bytes(claim)
    build=a.root/'approved'
    meta=dict(host=str(s.host),binary=str(build/'age_validity_source.bin'),image=(build/'age_validity_source.id').read_text().strip(),
              base_image=base,authority=a.authority,uniform=a.uniform,bytes=len(data),postings=len(table.rows),keys=len(table.keys),
              objects=len(table.objects),root=table.root.hex(),original_epochs=m.cuts[-1].epoch,assumptions=list(map(str,parents)))
    (dest/'job.json').write_text(json.dumps(meta,sort_keys=True,indent=2)+'\n')
    return meta


def verify(a):
    s,m,old=config(a)
    d=a.root/a.case/str(a.end)/a.job
    job=json.loads((d/'job.json').read_bytes());cert=(d/'receipt').read_bytes()
    table=History([(k,p,old.raw_hashes[p]) for k,p in sorted(old.terms)],uniform=job['uniform'])
    modes={}
    for kind in (['raw'] if job['authority']=='raw' else ['ordinary','grouped']):
        sets=patterns(s) if kind=='raw' else {'rare':questions(s,kind,False),'popular':questions(s,kind,True),'all':s.requests[kind]}
        for tag,q in sets.items():
            if kind=='raw':
                signature=signed.prove(s.trust.origin,s.signature,s.tree,a.end,s.notes,digest_only=True)
                ctx=caps.encode([cert,signature]);expected=replay.answers(s.raw,s.labels,q);issuer=None
            else:
                ctx=caps.encode([cert,compact_claim(kind,s.sources[kind],q),s.signature]);issuer=s.images[kind]
                expected=original.wanted(s,q)
            approved=source.authenticate(kind,s.trust,job['image'],bytes.fromhex(job['base_image']),issuer,s.host,s.notes,q,ctx)
            assert approved.root==table.root
            value=source.build(s,m,table,kind,q);packet,_=codec.encode(value)
            actual=source.read(kind,approved,q,codec.decode(packet))
            assert list(actual)==list(expected)
            if tag in ('rare','mixed'):
                bad=codec.decode(packet);bad[-1][3]=bad[-1][3]+bytes(32)
                reject(lambda:source.read(kind,approved,q,bad))
            modes[kind+'/'+tag]=dict(queries=len(q),returned=sum(map(len,actual)),warm_bytes=len(packet),context=len(ctx),
                anchors=len(value[-1][2]),native_frontier=len(value[-1][3])//32,sha256=sha256(packet).hexdigest())
    report=dict(signed=s.sources['ordinary'][2],raw=a.end,receipt_sha256=sha256(cert).hexdigest(),profiles=modes)
    (d/'queries.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');return report


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('action',choices=('prepare','execute','prove','verify'))
    cli.add_argument('case',choices=('go','sabre','large'));cli.add_argument('end',type=int);cli.add_argument('job')
    cli.add_argument('--authority',choices=('bh','raw','native','relative'),default='bh')
    cli.add_argument('--uniform',action='store_true')
    cli.add_argument('--root',type=Path,default=Path('tmp/age-validity-2026-11-22'))
    cli.add_argument('--threads',type=int,default=10)
    opt=cli.parse_args()
    print(json.dumps({'prepare':prepare,'execute':execute,'prove':execute,'verify':verify}[opt.action](opt),sort_keys=True))
