"""Cold selective group comparison under the new universal metadata and two existing resolved pairs of native authorities."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import external_prefix_caps as caps
from check_dual_issuer_views import data
from check_online_slot_dictionary import infrastructure
from check_original_anchor_stock_batch import tasks,OUT as CONTROLS
from checkpoint_service import State
from ct_balance_log import route
import dual_issuer_conventional as old
from dual_issuer_selective import produce,read_native_fields,public_rows
from dual_issuer_views import APPROVED,AREA,authorise,build_job,prove_views,verify_views
from multihead_repair_receiver import best_transport,transport
from original_anchor_source import load_sample
from packed_digit_runs import require
import scaled_go_rank_control as stock_rank


def rank_args(requests):
    rows=public_rows(requests)
    order={e:j for j,e in enumerate(sorted(rows))}
    return {order[i]:State(n,r,b) for i,n,r,b,g in rows.values()},tuple([order[e],pin,praw,k,lo,hi,last,bi]
        for e,k,n,raw,bi,bg,pin,praw,lo,hi,last in requests)


def receiver(case,n,requests,wire):
    tag,family,mode,physical,signed,public,body=transport(wire);require(tag==b'DYread01','different universal native service')
    base=Path('tmp');_,trust,binary,host,notes=infrastructure(case,'ordinary',base)
    images=dict(ordinary=binary,grouped=infrastructure(case,'grouped',base)[2])
    rows=public_rows(requests)
    with TemporaryDirectory() as folder:
        proof=Path(folder)/'source.receipt';proof.write_bytes(physical)
        if family=='DY':
            authority=authorise(trust,images,host,proof,signed,notes);verify_views(authority,rows.values(),public)
        else:
            require(family in ('BH','BN'),'incorrect registered native source')
            pinned,_=old.existing_files(family,case,n);old.verify_pair(trust,images,host,pinned,proof,family,signed,notes,requests,public)
    if mode=='groups':return read_native_fields(requests,body)
    require(mode=='rank','invalid native data proof')
    views,qs=rank_args(requests)
    answers,_=stock_rank.answer(views,qs,body)
    return tuple(tuple(a) for a in answers)


def fresh_names(s,sample):
    requested=set(sample.names.values());freq={}
    for ls in s.labels:
        for k in set(ls):freq[k]=freq.get(k,0)+1
    keep=max((k for k in freq if k not in requested),key=lambda k:(freq[k],k))
    miss=b'new-query-after-universal-DY-origin';require(miss not in freq and miss not in requested,'different never-registered query')
    result=[]
    for i,(b,g) in enumerate(zip(s.views['ordinary'],s.views['grouped'],strict=True)):
        for k in (keep,miss):
            for hi,last in ((b.size,True),(max(0,b.size-1),False)):
                lo=max(0,hi-16);result.append([i,k,b.size,b.raw,b.mapping,g.root,hi,s.tree.at(hi).root,lo,hi,last])
    return result


def check(case,n,cohorts):
    s=data(case,n);sample=load_sample(case,n);previous=128 if case=='go' else 0
    dy=AREA/(case+str(n)+('-from-'+str(previous) if previous else ''))/'receipt'
    _,expected,tree,allrows=build_job(s)
    held=authorise(s.trust,s.images,s.host,dy,s.signature,s.notes);require(held==expected,'genuine incremental and from-scratch state differ')
    area=AREA/(case+str(n)+'-windows');area.mkdir(parents=True,exist_ok=True)
    output=json.loads((area/'verified.json').read_text()) if (area/'verified.json').exists() else {}
    for label in cohorts:
        req=fresh_names(s,sample) if label in ('unseen','interior') else tasks(sample,s,label)
        if label=='interior':req=[q for q in req if q[0] in (1,(len(allrows)-1)//2)]
        wanted=[]
        for e,k,n0,raw,bi,bg,pin,praw,l,h,last in req:
            hits=[p for p in range(l,h) if k in s.labels[p]];wanted.append(tuple((p,s.raw[p]) for p in (hits[-1:] if last else hits)))
        wanted=tuple(wanted);need=sha256(caps.encode(wanted)).hexdigest()
        refs,info=produce(s,req,tree);native=old.compact_pair(s,req)
        views,qs=rank_args(req)
        native_archive=SimpleNamespace(native=[s.ordinary.native[e] for e in sorted(public_rows(req))],versions=s.ordinary.versions)
        fallback,_=stock_rank.emit(native_archive,views,s.tree,s.raw,qs,'rank-final')
        (area/(label+'.requests')).write_bytes(caps.encode(req));arm={}
        for mode,body in (('groups',refs[1:]),('rank',fallback)):
            application,codec=best_transport(body)
            for family in ('DY','BH','BN'):
                qproof=refs[0] if family=='DY' else native
                authoritative=dy if family=='DY' else old.existing_files(family,case,n)[1]
                if family!='DY':require(authoritative.exists(),'missing existing genuine aggregated source')
                packet,enc=best_transport([b'DYread01',family,mode,authoritative.read_bytes(),s.signature,qproof,body])
                path=area/(label+'-'+family+'-'+mode+'.cold');path.write_bytes(packet)
                restored=receiver(case,n,req,path.read_bytes())
                require(caps.encode(restored)==caps.encode(wanted),'different completely authenticated records')
                arm[family+'-'+mode]=dict(bytes=len(packet),codec=enc,proof_bytes=len(qproof),app_bytes=len(application),
                    app_codec=codec,source_bytes=authoritative.stat().st_size,original_answer_sha256=need)
                print(case,label,mode,family,len(qproof),len(packet),flush=True)
        conventional=CONTROLS/(case+str(n))/label/'result.json'
        controls={}
        if conventional.exists():
            for k,v in json.loads(conventional.read_text()).items():
                if 'answer' in v:
                    require(v['answer']==need,'different old benchmark user cohort');controls[k]=v['cold']
        output[label]=dict(count=len(req),**info,arms=arm,original_controls=controls)
        # Under the combined real reader, try to change a held original map across every duplicate request for that view.
        bad=[list(x) for x in req]
        for m in bad:
            if m[0]==1:m[4]=bytes(32)
        for family in ('DY','BH'):
            try:receiver(case,n,bad,(area/(label+'-'+family+'-groups.cold')).read_bytes())
            except ValueError:pass
            else:raise AssertionError('accepted the wrong old binary mapping under '+family)
    (area/'verified.json').write_text(json.dumps(output,indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=('go','sabre'));p.add_argument('n',type=int)
    p.add_argument('--cohorts',nargs='+',default=['audit','sparse','unseen','interior'])
    a=p.parse_args();check(a.case,a.n,a.cohorts)
