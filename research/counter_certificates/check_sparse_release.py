"""Check the low-output crossover on the same genuine old and later public states."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace

from check_dual_issuer_selective import rank_args,receiver
from check_original_anchor_stock_batch import raw_replay
from check_release_source_controls import permitted,read
import dual_issuer_conventional as ordinary
import dual_issuer_selective as sel
import dual_issuer_views as dual
import external_prefix_caps as caps
import held_dual_queries as split
import held_dual_suffix as pause
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require
import scaled_go_rank_control as rank


def run(case,c,n):
    s=pause.bare(case,n);old=pause.bare(case,c);home=pause.DIR/(case+str(c)+'-'+str(n))
    out=home/'sparse';out.mkdir(exist_ok=True);freq=Counter(k for keys in s.labels for k in set(keys))
    recent=set(k for labels in s.labels[-8:] for k in labels)
    rare=min(recent or freq.keys(),key=lambda k:(freq[k],k));missing=b'fresh-release-sparse-nonexistent';require(missing not in freq,'wrong negative query')
    req=[];truth=[]
    for e,(x,y) in enumerate(zip(s.views['ordinary'],s.views['grouped'],strict=True)):
        for key in (rare,missing):
            for hi,last in ((x.size,True),(max(0,x.size-1),False)):
                lo=max(0,hi-8);req.append([e,key,x.size,x.raw,x.mapping,y.root,hi,s.tree.at(hi).root,lo,hi,last])
                hits=[(p,s.raw[p]) for p in range(lo,hi) if key in s.labels[p]];truth.append(tuple(hits[-1:] if last else hits))
    if not any(truth):
        x=s.views['ordinary'][-1];y=s.views['grouped'][-1]
        req.append([len(s.views['ordinary'])-1,rare,x.size,x.raw,x.mapping,y.root,x.size,x.raw,0,x.size,True])
        truth.append(tuple((i,s.raw[i]) for i in [max(i for i,v in enumerate(s.labels) if rare in v)]))
    truth=tuple(truth);raw=(home/'genesis.cold').read_bytes();require(tuple(raw_replay(case,req,raw))==truth,'wrong sparse genesis answers')
    _,_,tree,_=dual.build_job(s);groups,_=sel.produce(s,req,tree);views,rqs=rank_args(req)
    arc=SimpleNamespace(native=[s.ordinary.native[e] for e in sorted(sel.public_rows(req))],versions=s.ordinary.versions)
    point,_=rank.emit(arc,views,s.tree,s.raw,rqs,'rank-final');later=permitted(case,n).read_bytes();end=len(s.views['ordinary'])-1
    a=len(old.views['ordinary'])-1;ids=sorted(set(q[0] for q in req)-{a,end})
    proofs=[s.catalogues[k].prove(ids) if ids else b'' for k in ('ordinary','grouped')]
    native=[proofs,groups[1:]];separated=[proofs,split.produce(s,old,a,req)]
    costs={'genesis':len(raw)};cold={}
    for family in (('DY',) if n==189 else ('DY','BH','BN')):
        proof=groups[0] if family=='DY' else ordinary.compact_pair(s,req)
        seal=later if family=='DY' else ordinary.existing_files(family,case,n)[1].read_bytes()
        for mode,payload in [('groups',groups[1:]),('rank',point)]:
            w,_=best_transport([b'DYread01',family,mode,seal,s.signature,proof,payload])
            require(receiver(case,n,req,w)==truth,'different genuine sparse published source');costs[family+'-'+mode]=len(w)
    held=(home/'initial/held').read_bytes();meta=caps.decode((home/'initial/start.cbor').read_bytes());memory=(home/'initial/linear.memory').read_bytes()
    for role in ('resident','digest-only','completely-cold'):
        fields=transport((home/('digest-only.suffix' if role=='digest-only' else 'resident.suffix')).read_bytes())
        acquisition=transport((home/'initial/enrollment').read_bytes()) if role=='completely-cold' else None
        for strict in (False,True):
            candidates=[]
            for label,body in (('split',separated),('later-native',native)):
                w,enc=best_transport([b'RLeconom',acquisition,later if strict else None,fields,label,body]);candidates.append((len(w),label,enc,w))
            size,label,enc,wire=min(candidates)
            require(read(case,req,wire,held=held if acquisition is None else None,resident=(meta,memory) if role=='resident' else None)==truth,
                    'incorrect authentic sparse held-state outputs')
            name=role+('-registered' if strict else '-canonical');costs[name]=size
            (out/(name+'.wire')).write_bytes(wire);print(case,name,size,label,flush=True)
    results=dict(queries=len(req),distinct_returned=len({p for answer in truth for p,_ in answer}),costs=costs,
        answer=sha256(caps.encode(truth)).hexdigest())
    (out/'checked.json').write_text(json.dumps(results,indent=2)+'\n');print(case,results)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('c',type=int);p.add_argument('n',type=int)
    a=p.parse_args();run(a.case,a.c,a.n)
