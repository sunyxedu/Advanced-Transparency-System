"""Price complete matched original historical answers, native map batches, backward rows and address feeds."""

from argparse import ArgumentParser
from bisect import bisect_left
from collections import Counter
from contextlib import closing
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import process_time,perf_counter

from bench_vindex_dated_storage import Original
from check_version_page_service import load
from compare_backward_aux import fq_prove,avl_prove
from compare_backward_costs import point_costs,watch_hashes
from compare_backward_origin import answer_hash,structures
from compare_backward_paid import radix_fields,stock_shrink
from compare_backward_service import receive,unpack,wire
from compare_backward_windows import raw_part,stock_map_proofs,post_options
from compare_backward_workload import AREA,Z3,Z12,compress,decompress
from external_prefix_caps import decode,encode
import grouped_incidence_neighbor_query as avl
from grouped_incidence_codec import pack as avl_compact
import incidence_query as fq
from incidence_query_codec import alternatives
from packed_digit_runs import require


def cheap(obj):
    record=encode(obj)
    return min(len(record),len(Z3.compress(record)))


def posting_sets(choices):
    if len(choices)==1:return [[x] for x in choices[0]]
    best=[min(menu,key=cheap) for menu in choices]
    configs=[best,[row[0] for row in choices]]
    for j,menu in enumerate(choices):
        for item in menu:
            copy=best.copy();copy[j]=item;configs.append(copy)
    return configs


def guarded(kind,option):
    return kind not in ('rd','hyp','vi') or all(form is None or form[0]==0 for form in option[2])


def alternatives_for(ctx,db,e,qs,answers,checks):
    if not qs:return {arm:[None] for arm in ('rd','hyp','vi','fq','avl')}
    names=[q[0] for q in qs];n=ctx.scope[e-1][0]
    by_post=[post_options(ctx.radix,e,n,q,[p for p,_ in ans]) for q,ans in zip(qs,answers,strict=True)]
    menus=posting_sets(by_post)
    joint=ctx.data.proof(e,names)
    literal=ctx.data.proof(e,names,full=True)
    require(encode(joint)==encode(literal),'fully materialized native history yielded a different exact proof')
    checks['same_root_exact_comparisons']+=1
    present_points=[ctx.radix.key(e,k)[0] for k in names]
    direct=[(0,present_points),(1,joint)]
    hyper=[(1,ctx.data.proof(e,names,mode='address'))]
    native=stock_map_proofs(db,e,names)
    direct+=[(mode+2,radix_fields(point,names,mode)) for mode,point in direct]
    hyper+=[(mode+2,radix_fields(point,names,mode)) for mode,point in hyper]
    native+=[stock_shrink(p,names) for p in native]
    arms={}
    for k,points in [('rd',direct),('hyp',hyper),('vi',native)]:
        candidates=[]
        for mode,point in points:
            versions=[[mode,point,v] for v in menus]
            # The separate common raw section also competes. Retain the best independent index variants
            # per point format and the ordinary guarded-posting version under the final whole-packet tariff.
            if len(qs)>1:
                versions=sorted(versions,key=cheap)[:3]+[[mode,point,[x[0] for x in by_post]]]
            candidates+=versions
        arms[k]=candidates
    snap=ctx.banks[e-1];pin,tree=ctx.avls[e-1]
    freq0=[];avl0=[]
    for q,ans in zip(qs,answers,strict=True):
        k,lo,hi,last=q;gold=[p for p,_ in ans]
        original,ps=fq.serve(ctx.bank,snap,n,k,lo,hi,latest=last)
        require(ps==gold,'different original frequency posting')
        freq0.append(min((v for _,v in alternatives(ctx.bank,snap,k,lo,hi,last,original)),key=cheap))
        orig,ps,_=avl.serve(pin,tree,ctx.positions,n,k,lo,hi,latest=last)
        require(ps==gold,'different original AVL posting')
        avl0.append(min((orig,avl_compact(pin,lo,hi,last,orig)),key=cheap))
    arms['fq']=[[0,freq0],[1,fq_prove(ctx.bank,snap,qs)]]
    arms['avl']=[[0,avl0],[1,avl_prove(tree,ctx.positions,qs)]]
    return arms


def core(case):
    d=AREA/case
    qs=decode((d/'schedule').read_bytes())
    src,dates,rows,raw,posts,signed,oldpins=load(case);end=len(dates)
    independent=decode((d/f'compile-{end}.scopes').read_bytes())
    expected=json.loads((d/f'compile-{end}.json').read_bytes())
    # The independently run source reader used just raw bodies, the held original calendar, WASM and signature.
    require(expected['signed_size']==signed and [s[5] for s in independent]==oldpins[1:],'inconsistent original feed or VIndex')
    labels=[[] for _ in rows]
    for k,events in posts.items():
        for p in events:labels[p].append(k)
    started=perf_counter();ctx=structures(dates,rows,labels,raw,full=True)
    require(ctx.scope==independent,'layout differs from independently signed-original reconstruction')
    flat=(Path('tmp/incidence-directory-2026-11-25')/case/'frequency.pins')
    avl_path=Path('tmp/grouped-incidence-avl-2026-11-25')/'neighbors'/case/'pins'
    require(decode(flat.read_bytes())==[x[6] for x in ctx.scope] and decode(avl_path.read_bytes())==[x[7] for x in ctx.scope],
            'unrelated independently stored frequency or AVL historical evidence')
    checks=Counter();results=[];folder=d/'packets';folder.mkdir(exist_ok=True)
    time_build=perf_counter()-started
    # Record true materialized arrays and the matched global-feed archive, excluding common raw and POST objects.
    history=dict(captured_rows=len(ctx.radix.bank),full_literal_cell_bytes=len(ctx.data.words),
       full_literal_cell_count=len(ctx.data.words)//32,flat_pointer_field_bytes=sum(map(len,ctx.data.tapes)),
       address_feed_perfect_hash_bytes=32*sum(map(len,ctx.data.feed.layers)),
       distinct_literal_names=len(posts),whole_snapshots_materialize_future_knowledge=False,
       same_source_all_layouts_build_wall_s=time_build,by_layout_cpu=ctx.times)
    with closing(Original(src,True)) as db:
        for qindex,ask in enumerate(qs):
            label,epoch,n,pin,requests=ask;scope=ctx.scope[epoch-1]
            answers=[]
            for k,lo,hi,last in requests:
                events=posts.get(k,());sel=events[bisect_left(events,lo):bisect_left(events,hi)]
                if last:sel=sel[-1:]
                answers.append([(p,rows[p]) for p in sel])
            signature=answer_hash(answers)
            own=expected['direct_original_answer_sha256s'][f'{epoch}-{label}']
            require(signature==own,'independently executed old mapper found other original bytes')
            common=raw_part(raw,rows,n,[[p for p,_ in hits] for hits in answers])
            rc,rc_codec=compress(common,major=len(encode(common))>300000)
            active=[q for q in requests if q[1]<q[2]]
            targets=[a for a,q in zip(answers,requests,strict=True) if q[1]<q[2]]
            m=alternatives_for(ctx,db,epoch,active,targets,checks)
            score={}
            positions={p for a in answers for p,_ in a}
            for arm,options in m.items():
                kind=arm if active else 'empty'
                # Deduplicate feasible serializations before paying real whole-message compression.
                uniq={encode(v):v for v in options}; alternatives_list=list(uniq.values())
                fast_options=[item for item in alternatives_list if guarded(kind,item)]
                # At large payloads put several separate index/receipt choices into the complete
                # codec. Also try every point format's cheapest index so all comparators benefit.
                if len(rc)>65536 and len(alternatives_list)>5:
                    choice=sorted(alternatives_list,key=cheap)
                    per_mode={}
                    for candidate in choice:per_mode.setdefault(candidate[0],candidate)
                    reduced=choice[:4]+list(per_mode.values())+fast_options
                    alternatives_list=list({encode(v):v for v in reduced}.values())
                small=[]
                for option in alternatives_list:
                    pkt,codec=wire(kind,option,common,rc)
                    small.append((len(pkt),pkt,codec,option))
                length,pkt,codec,option=min(small,key=lambda z:z[0])
                key=(qindex,arm);out=folder/f'{qindex}.{arm}';out.write_bytes(pkt)
                t=process_time();actual=receive(scope,ask,pkt);cpu=process_time()-t
                require(actual==answers,'different complete cold answer under '+arm)
                with watch_hashes() as calls:
                    require(receive(scope,ask,pkt)==answers,'metered real answer changed')
                index_bytes=len(compress([kind,option])[0])
                score[arm]=dict(bytes=length,codec=codec,selected_mode=option[0] if option else None,verified_cpu_ms=1000*cpu,
                       compressed_index=index_bytes,whole_candidates=len(small),wire_sha256=sha256(pkt).hexdigest(),
                       sha256_calls=calls[0],sha256_compression_blocks=calls[1],**point_costs(arm,option))
                gl,gp,gcodec,gform=min((candidate for candidate in small if guarded(kind,candidate[3])),key=lambda x:x[0])
                (folder/f'{qindex}.{arm}.guard').write_bytes(gp)
                if gp==pkt:gcpu=cpu;gcalls=list(calls)
                else:
                    t=process_time();got=receive(scope,ask,gp);gcpu=process_time()-t
                    require(got==answers,'guard-only alternate gave different genuine raw answer')
                    with watch_hashes() as measured:
                        require(receive(scope,ask,gp)==answers,'incorrect metered guard-only answer')
                    gcalls=list(measured)
                score[arm]['guard_only']=dict(bytes=gl,codec=gcodec,sha256_calls=gcalls[0],sha256_compression_blocks=gcalls[1],
                                              verified_cpu_ms=1000*gcpu,selected_mode=gform[0] if gform else None,
                                              wire_sha256=sha256(gp).hexdigest())
            # Every local format has the same raw object, including all aliases and a single native frontier.
            results.append(dict(label=label,epoch=epoch,n=n,key_count=len(requests),answer_rows=sum(map(len,answers)),unique_raw_rows=len(positions),
                 raw_body_bytes=sum(len(rows[p]) for p in positions),raw_frontier_words=len(common[2])//32,
                 compressed_shared_raw_bytes=len(rc),compressed_shared_raw_codec=rc_codec,answers_sha256=signature,arms=score))
            print(case,qindex,label,{arm:v['bytes'] for arm,v in score.items()},flush=True)
    cmd=[sys.executable,Path(__file__).with_name('compare_backward_service.py').resolve(),d/f'compile-{end}.scopes',d/'schedule',folder]
    with TemporaryDirectory() as fresh:
        p=subprocess.run(cmd,cwd=fresh,capture_output=True)
    require(p.returncode==0,'fresh held-root service: '+p.stderr.decode(errors='replace')[-900:])
    for i,arm,golden,secs in decode(p.stdout):
        require(golden==results[i]['answers_sha256'],'different fresh held-root answer')
        results[i]['arms'][arm]['fresh_cpu_ms']=secs*1e3
    report=dict(case=case,source_signed_size=signed,source_policy=expected['policy_sha256'],raw_count=len(rows),
         require_registered_calendar_and_projection=True,large_new_source_seal=False,
         scope_sha256=expected['issue_scope_sha256'],history=history,checks=dict(checks),prices=results)
    (d/'comparison.json').write_text(json.dumps(report,indent=2)+'\n')


if __name__=='__main__':
    args=ArgumentParser(description=__doc__);args.add_argument('case',choices=['sabre','argon','go49152','go']);a=args.parse_args()
    core(a.case)
