"""Generate, verify, and price a static weighted service under the same original history pins."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from alphabetic_source import compact_claim
from check_extended_source_queries import questions
from check_mapper_ranges_extended import patterns
from check_sorted_edit_edges import config
from check_sorted_edit_source import execute,reject
import check_shared_window_service as original
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import raw_window_replay as replay
import shared_window_codec as codec
import shared_window_genesis_head as signed
from validity_code_lengths import Weighted
from validity_history import History
import validity_source as source
import weighted_validity_source as weighted
import omega_validity_source as omega
import age_core_recode as cores
from explicit_validity_path import attach


def run(a):
    s,m,old=config(a)
    universal=a.profile=='omega'
    rounded=a.profile.startswith('compact')
    pair={'core31':(3,1),'core23':(2,3),'compact31':(3,1),'compact23':(2,3)}.get(a.profile)
    dated=History([(k,p,old.raw_hashes[p]) for k,p in sorted(old.terms)],uniform=bool(pair))
    if pair:
        index=cores.SharedCores(dated,*pair,rounded=rounded);name='core_validity'
        build=a.root/('compact-approved' if rounded else 'core-approved')
    elif universal:
        index=omega.OmegaTable(dated);name='omega_validity';build=a.root/'omega-approved'
    else:
        index=Weighted(dated,a.end,a.extra);name='weighted_validity';build=a.root/'weight-approved'
    image=(build/(name+'.id')).read_text().strip()
    base=bytes.fromhex((a.root/'approved/age_validity_source.id').read_text().strip())
    bh=bytes.fromhex(Path('tmp/flat-sorted-source-2026-11-22/approved/flat_sorted_source.id').read_text().strip())
    step=bytes.fromhex((a.root/'step-approved/age_validity_step.id').read_text().strip()) if universal else None
    identities=(bytes.fromhex(image),base,step,bh)
    d=a.root/a.case/str(a.end)/a.job
    if a.action=='prepare':
        d.mkdir(parents=True,exist_ok=True)
        parent=d.parent/a.parent
        j=json.loads((parent/'job.json').read_bytes())
        source_type='step' if j['image']==(step.hex() if step else '') else 'static'
        origin=verified_journal(s.host,(step if source_type=='step' else base).hex(),parent/'receipt')
        parents=[str(parent/'receipt')]
        stats={}
        if pair:
            data,out=cores.transfer(base,origin,index,pair,rounded=rounded)
            stats=dict(native_hashes=len(index.cells),ages=list(pair))
        elif universal:
            prior=previous=None
            if a.previous:
                earlier=d.parent/a.previous
                previous=verified_journal(s.host,image,earlier/'receipt')
                parents.append(str(earlier/'receipt'))
                prior=History([v for v in dated.rows if v[1]<a.start])
            data,out,stats=omega.make(identities,source_type,origin,previous,prior,dated)
        else:
            data,out=weighted.transfer(base,origin,index,a.extra)
        if (d/'receipt').exists() and (d/'input').read_bytes()!=data:raise ValueError('different sealed source')
        (d/'expected').write_bytes(out);(d/'input').write_bytes(data)
        meta=dict(host=str(s.host),image=image,binary=str(build/(name+'.bin')),
                assumptions=parents,authority=j['authority'],extra=a.extra,object_count=len(index.objects),profile=a.profile,**stats)
        (d/'job.json').write_text(json.dumps(meta,indent=2,sort_keys=True)+'\n')
        return meta
    meta=json.loads((d/'job.json').read_bytes())
    journal=verified_journal(s.host,image,d/'receipt')
    cert=(d/'receipt').read_bytes()
    result={}
    for kind in (('raw',) if meta['authority']=='raw' else ('ordinary','grouped')):
        sets=patterns(s) if kind=='raw' else dict(sparse=questions(s,kind,False),dense=questions(s,kind,True),all=s.requests[kind])
        for label,q in sets.items():
            if kind=='raw':
                sig=signed.prove(s.trust.origin,s.signature,s.tree,a.end,s.notes,digest_only=True)
                parts=[cert,sig];issuer=None;truth=replay.answers(s.raw,s.labels,q)
            else:
                parts=[cert,compact_claim(kind,s.sources[kind],q),s.signature]
                issuer=s.images[kind];truth=original.wanted(s,q)
            if pair:
                state=cores.bind(kind,s.trust,base,bh,issuer,s.notes,q,parts,journal,pair,rounded=rounded)
                reject(lambda:cores.bind(kind,s.trust,base,bh,issuer,s.notes,q,parts,journal,pair[::-1],rounded=rounded))
            elif universal:
                state=omega.bind(kind,s.trust,identities,issuer,s.notes,q,parts,journal)
                reject(lambda:omega.bind(kind,s.trust,(bytes(32),*identities[1:]),issuer,s.notes,q,parts,journal))
            else:
                state=weighted.bind(kind,s.trust,base,bh,issuer,s.notes,q,parts,journal,extra=a.extra)
                reject(lambda:weighted.bind(kind,s.trust,base,bh,issuer,s.notes,q,parts,journal,extra=a.extra+1))
            packet=source.build(s,m,index,kind,q,compact=True);wire,_=codec.encode(packet)
            answer=source.read(kind,state,q,codec.decode(wire))
            assert list(answer)==list(truth)
            if pair:
                explicit=packet.copy();explicit[-1]=attach(index,packet[-1]);sent,_=codec.encode(explicit)
                assert source.read(kind,state,q,codec.decode(sent))==answer
            if label in ('sparse','mixed'):
                corrupt=codec.decode(wire);corrupt[-1][3]+=bytes(32)
                reject(lambda:source.read(kind,state,q,corrupt))
            result[kind+'/'+label]=dict(queries=len(q),returned=sum(map(len,answer)),warm=len(wire),explicit_count_bytes=len(sent) if pair else None,sha256=sha256(wire).hexdigest())
    (d/'queries.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('prepare','execute','prove','verify'))
    p.add_argument('case');p.add_argument('end',type=int);p.add_argument('job')
    p.add_argument('--parent',default='bh');p.add_argument('--extra',type=int,default=0)
    p.add_argument('--profile',choices=('weighted','omega','core31','core23','compact31','compact23'),default='weighted')
    p.add_argument('--start',type=int,default=0);p.add_argument('--previous')
    p.add_argument('--threads',type=int,default=12)
    p.add_argument('--root',type=Path,default=Path('tmp/age-validity-2026-11-22'));a=p.parse_args()
    print(json.dumps(execute(a) if a.action in ('execute','prove') else run(a),sort_keys=True))
