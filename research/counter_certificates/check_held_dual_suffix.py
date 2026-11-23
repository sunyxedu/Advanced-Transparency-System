"""Check real resumable prior boundaries against the two unchanged native issuers and fresh signed suffix bodies."""

import argparse
import json
from hashlib import sha256
from pathlib import Path
from time import perf_counter

import external_prefix_caps as caps
from checkpoint_service import State
from ct_cold_disclosure import TreeHash
import dual_issuer_views as dual
import dual_issuer_selective as selective
import held_dual_suffix as pause
import held_dual_queries as split
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require
import registered_rows as grouped
import shared_issuance_cover as issued


def questions(s,c,e):
    old_labels={k for r in s.labels[:c] for k in r};new_labels={k for r in s.labels[c:] for k in r}
    common=old_labels&new_labels;chosen=[min(common)] if common else []
    if new_labels-old_labels:chosen.append(min(new_labels-old_labels))
    chosen.append(b'not-a-source-of-these-signed-release-queries')
    q=[]
    for j,(x,y) in enumerate(zip(s.views['ordinary'],s.views['grouped'],strict=True)):
        for key in chosen:
            for n,latest in ((x.size,True),(max(0,x.size-1),False)):
                q.append((j,key,x.size,x.raw,x.mapping,y.root,n,s.tree.at(n).root,max(0,n-32),n,latest))
    return q


def window(trust,req,wire,before,now,raw_end,*,observed=None):
    return window_fields(trust,req,transport(wire),before,now,raw_end,observed=observed)


def window_fields(trust,req,fields,before,now,raw_end,*,observed=None):
    x,y=now;a,b=before;catalogs,body=fields;known={a.index:(a.state,b.root),x.index:(x.state,y.root)}
    rows=selective.public_rows(req);indices=sorted(set(rows)-set(known));p=trust.rules();n,h=raw_end
    if indices:
        bi=issued.verify((p,x,n,h),indices,catalogs[0]);bg=issued.verify(grouped.VerifiedGroupSource(p,y,n,h),indices,catalogs[1])
        known.update((i,(bi[i],bg[i].root)) for i in indices)
    else:require(catalogs==[b'',b''],'unused native original issuer catalogues')
    for i,n,raw,bi,bg in rows.values():require((known[i][0],known[i][1])==(State(n,raw,bi),bg),'incorrect original dual historical root')
    return selective.read_native_fields(req,body) if observed is None else split.read(before,req,observed,body)


def run(case,c,n):
    old=pause.bare(case,c);source=pause.bare(case,n);dates=[v.size for v in source.views['ordinary']]
    a=dates.index(c);b=dates.index(n);area=pause.DIR/(case+str(c)+'-'+str(n));area.mkdir(parents=True,exist_ok=True)
    held,seed,memory=pause.enroll(case,c,area/'initial')
    bf,true_bi,gf,true_bg=pause.source_delta(old,source,a,b)
    exact=[source.views['ordinary'][-1].mapping,source.views['grouped'][-1].root]
    sig0,sig1=old.sources['ordinary'][2:],source.sources['ordinary'][2:]
    require(sig0==sig1,'prototype requires actual operator extension material when independent signed heads differ')
    req=questions(source,c,a);fake_tree=type('T',(),{'n':len(dates),'subroot':lambda _,x,y:b'\0'*32})()
    # Historical native membership is checked below using the two *actual* derived issuer histories.
    qfields,_=selective.produce(source,req,fake_tree);required=sorted(set(x[0] for x in req)-{a,b})
    arcs=[source.catalogues[k].prove(required) if required else b'' for k in ('ordinary','grouped')]
    qwire,qcodec=best_transport([arcs,qfields[1:]])
    split_wire,split_codec=best_transport([arcs,split.produce(source,old,a,req)])
    truth=[]
    for j,key,size,raw,bi,bg,pin,r,l,h,last in req:
        hits=tuple((i,source.raw[i]) for i in range(l,h) if key in source.labels[i]);truth.append(hits[-1:] if last else hits)
    report={}
    for name in ('resident','digest-only'):
        forms=[('resident',None)] if name=='resident' else pause.memory_openings(case,pause.lang.locations(case)[1],memory)
        prices={};chosen=None
        for form,opening in forms:
            test,enc=best_transport([b'RLsuffix',None if name=='resident' else seed,opening,source.signature,[],dates[a+1:b+1],source.raw[c:n],bf,gf])
            prices[form]=len(test)
            if chosen is None or len(test)<len(chosen[0]):chosen=test,enc,form
        wire,codec,form=chosen
        file=area/(name+'.suffix');file.write_bytes(wire);start=perf_counter();observed={};x,y,m=pause.replay(case,held,file.read_bytes(),resident=(seed,memory) if name=='resident' else None,check_end=exact,observe=observed)
        require(x==source.sources['ordinary'][1] and y==source.sources['grouped'][1] and
                true_bi.endswith(x.wire()) and true_bg.endswith(y.wire()),'conditional local replay diverged from independently stock-verified terminal')
        answers=window(source.trust,req,qwire,(old.sources['ordinary'][1],old.sources['grouped'][1]),(x,y),sig1)
        require(tuple(truth)==answers==window(source.trust,req,split_wire,(old.sources['ordinary'][1],old.sources['grouped'][1]),(x,y),
                sig1,observed=observed),'different authentic old/latest/suffix/empty windows')
        report[name]=dict(bytes=len(wire),memory_format=form,layout_candidates=prices,codec=codec,seconds=perf_counter()-start,query_bytes=len(qwire),query_codec=qcodec,split_query_bytes=len(split_wire),split_codec=split_codec,questions=len(req),
            exact_stock_endpoints=True,old_acquisition=json.loads((area/'initial/enroll.cost').read_text()),suffix_work=m,
            source_sha=sha256(wire).hexdigest(),answer_hash=sha256(caps.encode(answers)).hexdigest())
    (area/'queries').write_bytes(qwire);(area/'split-queries').write_bytes(split_wire);(area/'req').write_bytes(caps.encode(req));(area/'verified.json').write_text(json.dumps(report,indent=2)+'\n')
    print(case,c,n,{k:(v['bytes'],v['query_bytes']) for k,v in report.items()},flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('c',type=int);p.add_argument('n',type=int)
    a=p.parse_args();run(a.case,a.c,a.n)
