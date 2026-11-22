"""Price joint proofs with one shared original payload pool; check each chosen proof against the actual historical results."""

import argparse
from bisect import bisect_left
from hashlib import sha256
import json
from pathlib import Path

from alphabetic_source import compact_claim
from check_alphabetic_menu_large import sha_meter
from check_run_large_queries import distinct_routes
from check_shared_native_histories import ROOT,querysets
from check_shared_successor import material
from ct_semantic_index import verified_journal
import extended_successor as chain
import external_prefix_caps as caps
import flat_sorted_source as flat
import mixed_successor_histories as mixed
from native_crossover_reader import carriage
import shared_native_histories as native
import shared_window_codec as codec
from shared_window_service import pack_questions
import single_successor_source as source


def masks(asks,by_key,ends,all_small=False):
    keys=sorted(asks);allkeys=set(keys)
    if len(keys)<=1:return []
    if all_small and len(keys)<=7:
        return [(str(mask),{k for j,k in enumerate(keys) if mask>>j&1}) for mask in range(1,(1<<len(keys))-1)]
    near=native.choose(ends,asks,'per-key')
    available={k:bisect_left(by_key.get(k,()),ends[near[k]]) for k in keys}
    returned={k:len(chain.selected(by_key.get(k,()),asks[k])) for k in keys}
    ghosts={k:available[k]-returned[k] for k in keys}
    sizes=sorted(set(available.values()))
    choices=[('near-earlier',{k for k in keys if near[k]<len(ends)-1}),('all-but-first',allkeys-{keys[0]}),
             ('alternating',set(keys[::2])),('present',{k for k in keys if available[k]}),
             ('full',{k for k in keys if ghosts[k]==0}),('one-ghost',{k for k in keys if ghosts[k]<=1}),
             ('few-ghosts',{k for k in keys if ghosts[k]<=4}),
             ('highest-multiplicity',{k for k in keys if available[k]==sizes[-1]}),
             ('one-group',{k for k in keys if available[k]<=1})]
    if len(keys)>7:
        ranked=sorted(keys,key=lambda k:(len(by_key.get(k,()))-available[k],k))
        choices.append(('large-future',set(ranked[len(ranked)//2:])))
    seen=set();out=[]
    for label,c in choices:
        for lab,choice in [(label,c),(label+'-other',allkeys-c)]:
            v=frozenset(choice)
            if v and v!=allkeys and v not in seen:seen.add(v);out.append((lab,v))
    return out


def authority(s,a,case,n,role,bh,receipt,img,bhid):
    prior=(verified_journal(s.host,s.images[role],s.receipts[role]) if receipt else
        Path('tmp/run-source-control-2026-11-22/go49152/control/ordinary.journal').read_bytes())
    if receipt:return source.accept(role,s.trust,img,bhid,s.images[role],s.host,s.notes,receipt,bh,prior,s.signature,[],'per-key')
    return source.Approved(flat.bind(role,s.trust,s.images[role],prior,bh,s.signature,s.notes),'per-key',
                           len(a.rows),len(a.names),a.occ.root(),a.term.root())


def env_body(s,role,q,cert,bh,body):
    return [b'QXmixSC1',cert.read_bytes(),s.signature,[bh,compact_claim(role,s.sources[role],q),
        compact_claim('ordinary',s.sources['ordinary'],[]) if role!='ordinary' else b'',body]]


def folds(s,case,n,role):
    if role=='ordinary':return querysets(s,case,n)
    return {k:([[*r[:7],s.views[role][r[0]].root] for r in q],gold) for k,(q,gold) in querysets(s,case,n).items()}


def run(case,n,role,*,all_small=False,cohorts=None,refine=False):
    s,a,bh,cert,img,bhid=material(case,n)
    settings=authority(s,a,case,n,role,bh,cert,img,bhid)
    pos=native.key_positions(s.labels);ends=[v.size for v in s.views['ordinary']]
    area=ROOT/(case+str(n))/('mixed-'+role);area.mkdir(parents=True,exist_ok=True)
    out=area/'checked.json';info=json.loads(out.read_text()) if out.exists() else {}
    for name,(q,gold) in folds(s,case,n,role).items():
        if cohorts and name not in cohorts:continue
        with distinct_routes():
            needs=native.tasks(q);choices=masks(needs,pos,ends,all_small)
            (area/(name+'-request')).write_bytes(codec.encode(pack_questions(q))[0])
            (area/(name+'-answers')).write_bytes(caps.encode(gold))
            heap=[];tried=0;per_key=native.choose(ends,needs,'per-key')
            for label,names in choices:
                modes=('per-key','common') if len({per_key[k] for k in names})>1 else ('per-key',)
                for mode in modes:
                    body,stat=mixed.build(s,a,role,q,names,mode,pos,compact=True)
                    packed=codec.encode(body)[0];score=len(packed);tried+=1
                    heap.append((score,mode,label,stat,packed))
                    heap.sort(key=lambda v:(v[0],v[1],v[2]))
                    heap=heap[:3]
            if refine:
                lookup=dict(choices)
                for _,mode,lab,_,_ in list(heap):
                    for packed_coords in (False,True):
                        extended,metrics=mixed.build(s,a,role,q,lookup[lab],mode,pos,compact=packed_coords,optimize=True)
                        encoded=codec.encode(extended)[0];tried+=1
                        heap.append((len(encoded),mode,lab+'-exact'+('-packed' if packed_coords else '-literal'),metrics,encoded))
                heap.sort(key=lambda v:(v[0],v[1],v[2]))
                heap=heap[:5]
            unique={};report=[]
            for sz,mode,lab,meta,encoded in heap:
                digest=sha256(encoded).hexdigest()
                if digest in unique:continue
                unique[digest]=lab
                body=codec.decode(encoded)
                with sha_meter() as meter:
                    ans,verify=mixed.read(settings,s.sources['ordinary'],q,body)
                assert [sha256(caps.encode(x)).digest() for x in ans]==gold
                path=name+'-'+mode+'-'+lab
                record=dict(label=path,warm=sz,sha256=digest,sha_blocks=meter['blocks'],**meta,**verify)
                (area/(path+'.warm')).write_bytes(encoded)
                if cert:
                    sw,br,_=carriage(env_body(s,role,q,cert,bh,body))
                    for tag,data in [('sw',sw),('br',br)]:(area/(path+'.'+tag)).write_bytes(data)
                    record.update(standard=len(sw),brotli11=len(br),cold=min(len(sw),len(br)))
                report.append(record)
            info[name]=dict(questions=len(q),active_keys=len(needs),nontrivial_key_subsets=len(choices),
                            distinct_cover_candidates=tried,top=report)
            out.write_text(json.dumps(info,indent=2)+'\n')
            print(name,len(q),len(needs),tried,[(v['warm'],v.get('cold'),v['external_chain_steps']) for v in report],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int)
    p.add_argument('--role',default='ordinary',choices=('ordinary','grouped'))
    p.add_argument('--all-small',action='store_true');p.add_argument('--refine',action='store_true');p.add_argument('--cohort',action='append')
    v=p.parse_args();run(v.case,v.n,v.role,all_small=v.all_small,cohorts=v.cohort,refine=v.refine)
