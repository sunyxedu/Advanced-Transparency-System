"""Exercise a genuine, bounded-size original source extension that retains the full historical key contract."""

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
from validity_history import History
import validity_source as validity
import validity_update_source as update


def identities(root):
    build=root/'step-approved'
    image=(build/'age_validity_step.id').read_text().strip()
    base=(root/'approved/age_validity_source.id').read_text().strip()
    bh=Path('tmp/flat-sorted-source-2026-11-22/approved/flat_sorted_source.id').read_text().strip()
    return tuple(bytes.fromhex(x) for x in (image,base,bh))


def prepare(a):
    s,m,old=config(a)
    cuts=[x.size for x in m.cuts]
    start=cuts.index(a.start);stop=cuts.index(a.stop if a.stop is not None else a.end)
    ids=identities(a.root);image,base,bh=ids
    parents=[];priors=[];prior=None
    if a.parent:
        f=a.root/a.case/str(a.end)/a.parent/'receipt'
        p=base if a.bootstrap else image
        prior=p,verified_journal(s.host,p.hex(),f);parents.append(f)
    if a.authority!='core':
        assert stop==len(m.frames)
        if a.authority=='raw':
            _,_,_,_,_,f,_=inventory(a.case,a.end,Path('tmp/range-source-2026-11-22'))
            origins=[(s.trust.raw_image.hex(),f)]
        else:origins=[(s.images[k],s.receipts[k]) for k in ('ordinary','grouped')]
        for im,f in origins:
            priors.append((bytes.fromhex(im),verified_journal(s.host,im,f)));parents.append(f)
    data,claim,stats=update.make(s,m,start,stop,ids,prior,priors)
    d=a.root/a.case/str(a.end)/a.job;d.mkdir(parents=True,exist_ok=True)
    if (d/'receipt').exists() and (d/'input').read_bytes()!=data:raise ValueError('different sealed update')
    (d/'input').write_bytes(data);(d/'expected').write_bytes(claim)
    stats.update(host=str(s.host),binary=str(a.root/'step-approved/age_validity_step.bin'),image=image.hex(),
                 authority=a.authority,assumptions=list(map(str,parents)),bytes=len(data),start=cuts[start],end=cuts[stop],
                 original_occurrences=m.cuts[stop].count,added=m.cuts[stop].count-m.cuts[start].count)
    (d/'job.json').write_text(json.dumps(stats,indent=2,sort_keys=True)+'\n')
    return stats


def verify(a):
    s,m,old=config(a)
    table=History([(k,p,old.raw_hashes[p]) for k,p in sorted(old.terms)])
    d=a.root/a.case/str(a.end)/a.job
    job=json.loads((d/'job.json').read_bytes())
    receipt=(d/'receipt').read_bytes()
    ids=identities(a.root)
    full=verified_journal(s.host,ids[0].hex(),d/'receipt')
    checked=update.unwrap(full,*ids)
    reject(lambda:update.unwrap(full,bytes(32),*ids[1:]))
    report={}
    for kind in (['raw'] if job['authority']=='raw' else ['ordinary','grouped']):
        sets=patterns(s) if kind=='raw' else dict(sparse=questions(s,kind,False),dense=questions(s,kind,True),all=s.requests[kind])
        for name,q in sets.items():
            if kind=='raw':
                signature=signed.prove(s.trust.origin,s.signature,s.tree,a.end,s.notes,digest_only=True)
                parts=[receipt,signature];image=None;expected=replay.answers(s.raw,s.labels,q)
            else:
                parts=[receipt,compact_claim(kind,s.sources[kind],q),s.signature];image=s.images[kind];expected=original.wanted(s,q)
            auth=validity.bind(kind,s.trust,ids[2],image,s.notes,q,parts,checked)
            assert auth.root==table.root and auth.count==len(table.objects)
            packet=validity.build(s,m,table,kind,q,compact=True);wire,_=codec.encode(packet)
            actual=validity.read(kind,auth,q,codec.decode(wire))
            assert list(actual)==list(expected)
            report[kind+'/'+name]=dict(asks=len(q),outputs=sum(map(len,actual)),warm=len(wire),context=len(caps.encode(parts)))
    result=dict(digest=sha256(receipt).hexdigest(),signed=s.sources['ordinary'][2],modes=report)
    (d/'queries.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('prepare','execute','prove','verify'))
    p.add_argument('case',choices=('go','sabre','large'));p.add_argument('end',type=int);p.add_argument('job')
    p.add_argument('--start',type=int,default=0);p.add_argument('--stop',type=int)
    p.add_argument('--parent');p.add_argument('--bootstrap',action='store_true')
    p.add_argument('--authority',choices=('core','raw','native'),default='core')
    p.add_argument('--threads',type=int,default=12);p.add_argument('--root',type=Path,default=Path('tmp/age-validity-2026-11-22'))
    a=p.parse_args()
    print(json.dumps({'prepare':prepare,'execute':execute,'prove':execute,'verify':verify}[a.action](a),sort_keys=True))
