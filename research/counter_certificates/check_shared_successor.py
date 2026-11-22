"""Measure certified shared-fact chain optimization against same-source minimally stopped and genuine native controls."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from alphabetic_source import compact_claim
from check_alphabetic_menu_large import sha_meter
from check_run_large_queries import distinct_routes
from check_shared_native_histories import ROOT,querysets
from ct_semantic_index import verified_journal
import extended_successor as ex
import external_prefix_caps as caps
import flat_sorted_source as flat
from measure_run_source_controls import large_source
from native_crossover_reader import carriage
import shared_window_codec as codec
import shared_successor_queries as common
import single_successor_source as source
from snapshot_hash_archive import Archive
from successor_replay_optimum import cost,solve


def material(case,n):
    if n!=49152:
        s,a,out,_,bhid,bh=source.stage(case,n,'per-key');rec=out/'receipt'
        img=(source.ROOT/'approved/successor_source.id').read_text().strip()
        return s,a,bh,rec,img,bhid
    s=large_source();ar=Archive();flat.Material(s,ar)
    prior=Path('tmp/run-source-control-2026-11-22/go49152/control/BH.journal')
    bh=prior.read_bytes();bhid=(source.BH/'approved/flat_sorted_source.id').read_text().strip()
    a,_,j=source.witness(ar,bhid,bh,'per-key')
    assert j==(source.ROOT/'go49152/per-key/executed').read_bytes()
    return s,a,bh,None,None,bhid


def run(case,n,*,seconds=None):
    s,a,bh,cert,img,bhid=material(case,n);kind='ordinary'
    prior=(verified_journal(s.host,s.images[kind],s.receipts[kind]) if cert else
           Path('tmp/run-source-control-2026-11-22/go49152/control/ordinary.journal').read_bytes())
    if cert:
        approved=source.accept(kind,s.trust,img,bhid,s.images[kind],s.host,s.notes,cert,bh,prior,s.signature,[],'per-key')
    else:
        approved=source.Approved(flat.bind(kind,s.trust,s.images[kind],prior,bh,s.signature,s.notes),'per-key',
                                len(a.rows),len(a.names),a.occ.root(),a.term.root())
    area=ROOT/(case+str(n))/'rolling';area.mkdir(parents=True,exist_ok=True)
    reports={}
    for name,(q,gold) in querysets(s,case,n).items():
        problem,header=common.prepare(s,a,kind,q)
        regular=a.key_batch(problem.queries,s.raw);stats={}
        choices=[('original-shared-raw',regular,None,None)]
        seeds=[('minimal',problem.mandatory,None,0),('complete',{k:[(0,len(a.by_key[k]))] for k in problem.mandatory},None,0)]
        for weight in (0,3):
            plan,sol=solve(problem,hash_price=weight,seconds=seconds)
            seeds.append(('exact-'+str(weight),plan,sol,weight))
        seen={}
        for label,plan,solution,weight in seeds:
            for compact in (False,True):
                body,work=ex.make(problem,plan,s.raw,compact=compact,hash_price=weight)
                if solution is not None and not compact:assert cost(work,problem,weight)==solution['score']
                choices.append((label+('-packed' if compact else '-literal'),body,work,solution))
        for label,inner,work,solution in choices:
            full=[*header,inner];encoded=codec.encode(full)[0]
            digest=sha256(encoded).hexdigest()
            value=dict(warm_bytes=len(encoded),proof_sha256=digest)
            if solution is not None:value['solver']=solution
            if work is not None:value['literal_work']=work
            if digest in seen:
                value['same_as']=seen[digest]
            else:
                seen[digest]=label
                (area/(name+'-'+label+'.warm')).write_bytes(encoded)
                with distinct_routes(),sha_meter() as measured:
                    answers=common.read(approved,q,codec.decode(encoded))
                assert [sha256(caps.encode(z)).digest() for z in answers]==gold
                value['verify_sha_blocks']=measured['blocks']
                if cert:
                    z,b,_=carriage([b'SCshare1',cert.read_bytes(),s.signature,[1,bh,compact_claim(kind,s.sources[kind],q),full]])
                    (area/(name+'-'+label+'.sw')).write_bytes(z);(area/(name+'-'+label+'.br')).write_bytes(b)
                    value.update(standard=len(z),brotli11=len(b),cold=min(len(z),len(b)))
            stats[label]=value
        reports[name]=stats
        (area/'verified.json').write_text(json.dumps(reports,indent=2)+'\n')
        print(name,{k:(v['warm_bytes'],v.get('cold'),v.get('solver',{}).get('optimal')) for k,v in stats.items()},flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int)
    p.add_argument('--solver-seconds',type=float);args=p.parse_args();run(args.case,args.n,seconds=args.solver_seconds)
