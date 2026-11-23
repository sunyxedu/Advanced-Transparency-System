"""Detached single/assembled conditional history readers on independently halted real Go and certificate-transparency inputs."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_causal_cochange_origin import HOST,go_link,public,raw_prefix
from check_certified_mixed_name_source import earlier
from check_ct_certified_service import policy
from check_extended_source_queries import questions,native,cold
from check_shared_window_service import wanted
import confluent_mapper_block as cb
import confluent_original_source as auth
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from detached_graph_read import Trust
import external_prefix_caps as caps
from multihead_repair_receiver import best_transport,transport
from original_extension_indexes import build_case
from packed_digit_runs import require
from rfc_catalog_query import consistency_path
import shared_manifest_source as carry


ROOT=Path('tmp/confluent-mapper-2026-11-23');ENTRY=Path(__file__).resolve()


def forward(frames,labels,raw):
    parts=[]
    for f in frames:
        sites=[];hits={k:[] for k,_ in f.rows}
        for p in range(f.base,f.base+f.count):
            keys=sorted({route(k) for k in labels[p]})
            if keys:
                ix=len(sites);sites.append([p,TreeHash.leaf(raw[p])]);
                for k in keys:hits[k].append(ix)
        parts.append([sites,[hits[k] for k,_ in f.rows]])
    return parts


def isolated(mode,files,links):
    with TemporaryDirectory() as td:
        t=Path(td)
        for name,data in files.items():(t/name).write_bytes(data)
        for name,path in links.items():(t/name).symlink_to(path.resolve())
        reply=subprocess.run([sys.executable,ENTRY,'child',mode],cwd=t,capture_output=True)
        require(reply.returncode==0,reply.stderr.decode(errors='replace'));return caps.decode(reply.stdout)


def response(mode):
    read=lambda name:Path(name).read_bytes()
    if mode=='query':
        a=auth.serve(read('license'),read('pin'),caps.decode(read('requests')),caps.encode(transport(read('packet'))))
        return sha256(caps.encode(a)).digest()
    trust=Trust(*caps.decode(read('trust')));prev=None;cache=None
    if mode!='first':prev=read('pin'),read('old')
    if mode in ('later','assembled-query','single-query'):cache=read('old-normalized')
    incoming=transport(read('packet'))
    if mode=='ordinary':
        import rank_batch_service
        import binary_historical_control as binary
        from causal_cochange_origin import origin_extension
        from monotone_graph import Reader
        _,receipt,signed,links,body=incoming
        require(sha256(prev[1]).digest()==prev[0],'different actual earlier state')
        old=caps.decode(prev[1]); p=Reader(old[2]);before=binary.Endpoint.parse(p);p.done()
        with TemporaryDirectory() as tmp:
            f=Path(tmp)/'receipt';f.write_bytes(receipt)
            source=binary.verify_source(trust,Path('native.id').read_text().strip(),[f],Path('host').resolve(),signed,Path('go-note').resolve())
        requests=caps.decode(read('requests'));origin_extension(source,(before,old[3],old[4],None,None),links,requests,caps.decode(body)[1]);answer=rank_batch_service.read(source,requests,body)[0]
        return sha256(caps.encode(answer)).digest()
    if mode.endswith('-query'):incoming,witnesses=incoming
    r,arc,held,retained,views=auth.accepted(trust,Path('host').resolve(),Path('go-note').resolve(),caps.encode(incoming),
                        expected_end=caps.decode(read('end')),prior=prev,retained=cache)
    if mode=='first':return held,retained,cb.encode_recipe(r)
    left=caps.decode(prev[1])[-1];right=arc.header
    initial=auth.clock(auth.tag(trust),0,TreeHash.empty,trust.rules().initial_vm)
    def emit(headers):return caps.encode([b'CFview01',initial,headers,[v.encode() for v in views]])
    stitched=emit([left,right])
    if mode!='assembled-query':
        combo=cb.join_licensed(left,read('old-recipe'),right,cb.encode_recipe(r));one=emit([combo.header])
    if mode.endswith('-query'):
        context=stitched if mode=='assembled-query' else one
        value=auth.serve(context,sha256(context).digest(),caps.decode(read('requests')),caps.encode(witnesses))
        return sha256(caps.encode(value)).digest()
    return held,stitched,one


def run(case,n):
    oldn=20 if case=='go' else 16;directory=ROOT/(case+str(n));directory.mkdir(parents=True,exist_ok=True)
    graph,trust,wasm,vm,notes=public(case);cfg={'trust':(graph/'trust').read_bytes()};links={'host':HOST,'go-note':notes}
    _,before,_,sig,early_file=earlier(case,oldn);raw,_=raw_prefix(case)
    with policy(vm,wasm,trust.policy) as project:older_names=project(raw)
    first=[b'CFsrc001',early_file.read_bytes(),sig,carry.encode(before),forward(before,older_names,raw),[]];early,ec=best_transport(first)
    held,cached,old_recipe=isolated('first',dict(cfg,end=caps.encode(oldn),packet=early),links)
    # The old output, source clock and summary have been verified without any access to the newer semantic program output.
    s=build_case(case,n);frames=carry.from_binary_job(trust,s.ordinary.job()[0]);require(tuple(before)==frames[:len(before)],'different source prefix')
    after=frames[len(before):];next_file=Path('tmp/large-original-source-2026-11-22')/case/str(n)/'published'/str(len(frames))/'source.receipt'
    _,_,_,old_op,old_hash,_,h0=caps.decode(held)
    op=[] if (old_op,old_hash)==s.sources['ordinary'][2:] else go_link(Path('tmp/causal-cochange-origin-2026-11-23/go20'),'operator-extension',s.signature[0],old_op,old_hash,False)
    late=[b'CFsrc001',next_file.read_bytes(),s.signature,carry.encode(after),forward(after,s.labels,s.raw),op];wire,codec=best_transport(late)
    pin=sha256(held).digest();data=dict(cfg,end=caps.encode(n),packet=wire,pin=pin,old=held,**{'old-normalized':cached,'old-recipe':old_recipe})
    new,seq,whole=isolated('later',data,links)
    left=cb.Archive(cb.open_recipe(h0,old_recipe));right_recipe,right,new0,_,views=auth.accepted(trust,HOST,notes,caps.encode(late),expected_end=n,prior=(pin,held),retained=cached)
    require(views==tuple(s.views['ordinary']) and new0==new,'different original held BI release roots')
    combined=cb.join_licensed(left.header,old_recipe,right.header,cb.encode_recipe(right_recipe))
    # Independently authorize the single larger source without using any old artifact, then require a byte-identical merged header.
    direct=[b'CFsrc001',next_file.read_bytes(),s.signature,carry.encode(frames),forward(frames,s.labels,s.raw),[]]
    single,all_at_once,_,_,_=auth.accepted(trust,HOST,notes,caps.encode(direct),expected_end=n)
    require(combined.header==all_at_once.header and cb.encode_recipe(single)==cb.encode_recipe(cb.compose(cb.open_recipe(h0,old_recipe),right_recipe)),
            'licensed block splice differs from complete original chronological normalization')
    requests=[*questions(s,'ordinary',False),*questions(s,'ordinary',True)]
    truth=sha256(caps.encode(wanted(s,requests))).digest();results={};initial=caps.decode(seq)[1]
    for mode,arcs,lic in [('assembled',[left,right],seq),('single',[combined],whole)]:
        proofs=[]
        for e,stop,rawpin,name,lo,hi,last,mapping in requests:
            k=route(name).to_bytes(32,'big');parts=cb.prove_sequence(arcs,initial,k,lo,hi,last,s.raw.__getitem__)
            proofs.append([parts,list(consistency_path(s.tree.at(views[e].size),stop))])
        msg,codec0=best_transport(proofs);tracked=dict(license=lic,pin=sha256(lic).digest(),requests=caps.encode(requests),packet=msg)
        require(isolated('query',tracked,{})==truth,'cold immutable archive lost original payloads or query semantics')
        everything,comp=best_transport([late,proofs]);combo_input=dict(data,packet=everything,requests=caps.encode(requests))
        if mode=='assembled':del combo_input['old-recipe']
        assert isolated(mode+'-query',combo_input,links)==truth
        wrong=[list(v) for v in requests];wrong[-1][-1]=bytes(32)
        try:auth.serve(lic,sha256(lic).digest(),wrong,caps.encode(proofs))
        except ValueError:pass
        else:raise AssertionError('accepted false historical mapping root')
        results[mode]=dict(combined_later_authority_and_queries=len(everything),combined_codec=comp,queries=len(requests),positions=sum(map(len,wanted(s,requests))),warm_wire=len(msg),codec=codec0,
                           license_bytes=len(lic),output_sha256=truth.hex(),catalogue_rows=sum(len(a.cuts.rows) for a in arcs),
                           emission_vertices=sum(len(a.events) for a in arcs),false_original_root_rejected=True)
    baseline=native(s,'ordinary',requests);require(sha256(caps.encode(cold(s,'ordinary',requests,baseline))).digest()==truth,'native control differs')
    native_bytes=len(best_transport(baseline)[0])
    issue=s.ordinary.directory; paths=[op,list(consistency_path(issue.at(issue.count),len(before))),list(consistency_path(s.tree.at(n),oldn))]
    checked_native,cn=best_transport([b'CForig01',baseline[1],baseline[2],paths,baseline[3]])
    native_cfg=dict(cfg,pin=pin,old=held,packet=checked_native,requests=caps.encode(requests));native_links=dict(links,**{'native.id':graph.parent/'final-binary_issuances.id'})
    assert isolated('ordinary',native_cfg,native_links)==truth
    # Check a false submitted source position while keeping the original stock receipt, signatures and normalized references genuine.
    changed=caps.decode(caps.encode(late));flag=False
    for table,groups in changed[4]:
        if table:table[0][1]=bytes(32);flag=True;break
    require(flag,'no changed original digest for negative control')
    try:auth.accepted(trust,HOST,notes,caps.encode(changed),expected_end=n,prior=(pin,held),retained=cached)
    except ValueError:pass
    else:raise AssertionError('accepted a false original source hash')
    summary=dict(case=case,old=oldn,end=n,early_stock_sha256=sha256(early_file.read_bytes()).hexdigest(),later_stock_sha256=sha256(next_file.read_bytes()).hexdigest(),
                 earlier_authority_wire=len(early),earlier_codec=ec,later_authority_wire=len(wire),later_codec=codec,earlier_retained_normalization=len(cached),
                 earlier_conditional_recipe_bytes=len(old_recipe),later_conditional_recipe_bytes=len(cb.encode_recipe(right_recipe)),
                 whole_conditional_recipe_bytes=len(cb.encode_recipe(single)),operator_earlier_size=old_op,operator_later_size=s.sources['ordinary'][2],
                 one_licensed_real_path=True,matched_native_later_authority_and_queries=len(checked_native),matched_native_codec=cn,all_native_views=len(views),direct_native_cold_wire=native_bytes,wrong_original_payload_hash_rejected=True,results=results)
    (directory/'verified.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action');p.add_argument('arg');p.add_argument('n',type=int,nargs='?');a=p.parse_args()
    if a.action=='child':sys.stdout.buffer.write(caps.encode(response(a.arg)))
    else:run(a.arg,a.n)
