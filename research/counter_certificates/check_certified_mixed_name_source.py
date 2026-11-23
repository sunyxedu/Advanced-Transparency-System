"""Exercise an earlier-only fitted routing rule on independent genuine Go or Sabre small source receipts."""

import argparse
from bisect import bisect_right
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

import certified_mixed_name_source as mixed
from check_causal_cochange_origin import HOST,go_link,old_material,physical,public,raw_prefix
from check_ct_certified_service import policy
from check_extended_source_queries import questions,native,cold
from check_shared_window_service import open128,wanted
from checkpoint_service import State
from ct_balance_log import route
from detached_graph_read import Trust,signed_link
import external_prefix_caps as caps
from mixed_name_patricia import Profile,QueryLayout
from multihead_repair_receiver import best_transport,transport
import named_patricia_source as named
from original_extension_indexes import build_case
from packed_digit_runs import require
import shared_manifest_source as carry


ROOT=Path('tmp/certified-mixed-name-2026-11-23');ENTRY=Path(__file__).resolve()
CONFIG=(('hash',256),('lex',256),('cap-prefix',256),('uniform',256),('mixed',256),('uniform-capped',8192),('mixed-capped',8192))


def names_at(frames,labels):
    supplied=[];seen=set()
    for m in frames:
        chunk=sorted({v for line in labels[m.base:m.base+m.count] for v in line})
        for name,(k,_) in zip(chunk,m.rows,strict=True):
            require(route(name)==k,'wrong original normalized order')
            if k not in seen:seen.add(k);supplied.append(name)
    return supplied


def earlier(case,size):
    if size==128:
        old=open128(case);frames=carry.from_binary_job(old.trust,old.ordinary.job()[0]); signed=old.signature
        stem=Path('tmp/recursive-source-2026-11-20')/('source-'+case)/str(len(frames))/'source.receipt'
        return old.trust,frames,names_at(frames,old.labels),signed,stem
    trust,_,frames,_,signed=old_material(case);raw,_=raw_prefix(case);_,_,wasm,driver,_=public(case)
    with policy(driver,wasm,trust.policy) as apply:labels=apply(raw)
    require(sum(m.count for m in frames)==size,'different promised earlier horizon')
    return trust,frames,names_at(frames,labels),signed,physical(case)


def outside(role,paths,go):
    with TemporaryDirectory() as td:
        tmp=Path(td)
        for name,data in paths.items():(tmp/name).write_bytes(data)
        if role!='query':
            (tmp/'host').symlink_to(HOST.resolve());(tmp/'go-note').symlink_to(go.resolve())
        p=subprocess.run([sys.executable,ENTRY,'receiver',role],cwd=tmp,capture_output=True)
        require(p.returncode==0,p.stderr.decode(errors='replace'));return caps.decode(p.stdout)


def receiver(role):
    files=lambda name:Path(name).read_bytes()
    if role=='query':
        trusted=files('license');require(sha256(trusted).digest()==files('pin'),'wrong local derived roots')
        spec,epoch,headers,original=caps.decode(trusted); policy_file=Path('installed')
        out=mixed.read(spec,epoch,headers,[State.decode(v) for v in original],caps.decode(files('questions')),files('communication'),
                       installed=policy_file.read_bytes() if policy_file.exists() else None)
        return sha256(caps.encode(out)).digest()
    trust=Trust(*caps.decode(files('trust')));host=Path('host').resolve();go=Path('go-note').resolve()
    if role=='train':
        kind,B,e,n=caps.decode(files('parameters'))
        return mixed.begin(trust,host,go,kind,B,e,n,caps.encode(transport(files('training'))))
    held=files('held');h=caps.decode(held)
    heads,_,views,work=mixed.attach(trust,host,go,files('pin'),held,files('cache'),caps.encode(transport(files('attachment'))))
    spec=h[13];rule=mixed.public_rule(spec)
    return caps.encode([rule,h[6],heads,[v.encode() for v in views]]),work


def add_queries(s,config,held,local,views,positions,requests):
    spec=caps.decode(held)[13]; effective=mixed.effective_rule(spec); p=effective if isinstance(effective,Profile) else None
    words=[];hits={};all_open_bytes=0;query=[];old=caps.decode(held)[6]
    for e,pin,raw,k,lo,hi,last,aux in requests:
        require(views[e].mapping==aux,'test request used a different original issuer')
        q=k,pin,raw,lo,hi,last;query.append((e,aux,q));arc,idx,_=positions[e]
        key=route(k);times,seq=s.ordinary.versions.get(key,((),()));rank=bisect_right(times,views[e].size)-1
        point=seq[rank] if rank>=0 else None
        words.append(named.response(arc,idx,q,point,s.tree.at(views[e].size),s.raw))
        if p and e>old:
            o=p.opening(k);hits[o[2]]=o;all_open_bytes+=len(caps.encode(o))
    common={'license':local,'pin':sha256(local).digest(),'questions':caps.encode(query)}
    if p:
        modes=[('installed',b'MXknown1',b'',spec),('install_now',b'MXfull01',spec,None),
               ('unique_regions',b'MXparts1',[mixed.short_opening(o) for _,o in sorted(hits.items())],None)]
    else:modes=[('fixed',b'MXfixed1',b'',None)]
    truth=sha256(caps.encode(wanted(s,requests))).digest();stats={}
    for name,tag,control,installation in modes:
        values=[tag,control,words];form=caps.encode(values);data=dict(common,communication=form)
        if installation is not None:data['installed']=installation
        require(outside('query',data,s.notes)==truth,'different independently checked query result')
        wire,codec=best_transport(values)
        require(caps.encode(transport(wire))==form,'lossy measured query transport')
        stats[name]=dict(control_bytes=len(caps.encode(control)),response_bytes=len(form),transport_bytes=len(wire),codec=codec)
    wrong=[list(v) for v in query];wrong[0][1]=bytes(32)
    selected_spec,aged,stamps,orig=caps.decode(local)
    try:mixed.read(selected_spec,aged,stamps,[State.decode(o) for o in orig],wrong,form,installed=spec if p else None)
    except ValueError:pass
    else:raise AssertionError('accepted wrong original native root in request')
    # Additional mode-specific check through an interior raw pin, outside the priced common 15/21-request family.
    e=len(views)-1; bound=views[e]; n=max(0,bound.size-1); label=max(sorted({key for names in s.labels for key in names}),key=lambda k:sum(k in names for names in s.labels));q=(label,n,s.tree.at(n).root,max(0,n-10),n,True)
    arc,idx,_=positions[e]; clocks,seq=s.ordinary.versions[route(label)];j=bisect_right(clocks,bound.size)-1
    extra=named.response(arc,idx,q,seq[j],s.tree.at(bound.size),s.raw); value=mixed.lookup(QueryLayout(label,p.digest,p.opening(label)) if p else effective,
        caps.decode(local)[2][e],bound,q,extra,p is not None)
    gold=tuple((i,s.raw[i]) for i in range(q[3],q[4]) if label in s.labels[i])[-1:]
    require(value==gold,'wrong independently held interior raw cutoff')
    broken=bytearray(caps.decode(extra)[0]);broken[-1]^=1;parts=caps.decode(extra);parts[0]=bytes(broken)
    try:mixed.lookup(p or effective,caps.decode(local)[2][e],bound,q,caps.encode(parts),p is not None)
    except ValueError:pass
    else:raise AssertionError('accepted changed membership branch')
    if p:
        o=p.opening(label);bad=list(o);bad[5]=0 if o[5] else 1
        try:QueryLayout(label,p.digest,bad)
        except (ValueError,AssertionError):pass
        else:raise AssertionError('accepted altered routing region')
    return dict(extra_interior_pin=n,wrong_directory_rejected=True,changed_rule_region_rejected=p is not None,
                queries=len(requests),returned=sum(map(len,wanted(s,requests))),original_answer_sha256=truth.hex(),
                original_full_opening_bytes_if_repeated=all_open_bytes,distinct_regions_actually_opened=len(hits),
                one_time_profile_bytes=len(spec) if type(spec)is bytes else len(caps.encode(spec)),response_modes=stats)


def run(case,size):
    root=ROOT/(case+str(size));root.mkdir(parents=True,exist_ok=True);trust,frames,facts,sig,physical_old=earlier(case,size)
    graph,_,_,_,go=public(case);static={'trust':(graph/'trust').read_bytes()};epoch=len(frames)
    helds={};report=dict(case=case,training_size=size,releases_trained=epoch,training_keys=len(facts),presets={})
    oldinfo=None
    # No successor is loaded, and the isolated trainer has no successor input or manifest, while it selects every method.
    for kind,B in CONFIG:
        tag=f'{kind}-{B}';prefix=[b'MXprior1',physical_old.read_bytes(),sig,carry.encode(frames),[] if kind=='hash' else facts]
        payload,codec=best_transport(prefix)
        held,cache,training=outside('train',dict(static,training=payload,parameters=caps.encode([kind,B,epoch,size])),go)
        helds[tag]=(held,cache);h=caps.decode(held);spec=h[13];oldinfo=h[11:13]
        chosen=spec.hex() if type(spec)is bytes else spec
        report['presets'][tag]=dict(training=training,selected=chosen,earlier_packet_bytes=len(payload),earlier_codec=codec,
                                  retained_replay_bytes=len(cache),retained_anchor_bytes=len(held),published_rule_bytes=len(spec) if type(spec)is bytes else len(caps.encode(spec)),
                                  earlier_name_bytes=len(caps.encode(prefix[-1])),early_commitment=sha256(held).hexdigest())
        (root/(tag+'.commit')).write_bytes(held)
    end=144 if case=='go' else 464;s=build_case(case,end);later=carry.from_binary_job(s.trust,s.ordinary.job()[0]);allnames=names_at(later,s.labels)
    require(tuple(frames)==later[:epoch] and facts==allnames[:len(facts)],'later input changes original authenticated earlier simulation')
    newfact=allnames[len(facts):];tail=later[epoch:];authenticated=Path('tmp/large-original-source-2026-11-22')/case/str(end)/'published'/str(len(later))/'source.receipt'
    op=[] if oldinfo==list(s.sources['ordinary'][2:]) else go_link(Path('tmp/causal-cochange-origin-2026-11-23/go20'),'operator-extension',s.signature[0],*oldinfo,False)
    requests=[*questions(s,'ordinary',False),*questions(s,'ordinary',True)]
    methods=report['presets'];wire_map={};attachment_cache={}
    for kind,B in CONFIG:
        tag=f'{kind}-{B}';held,cache=helds[tag];spec=caps.decode(held)[13]
        need=mixed.effective_rule(spec).prefix!=0
        msg=[b'MXlater1',authenticated.read_bytes(),s.signature,carry.encode(tail),newfact if need else [],op];form=caps.encode(msg)
        if need not in attachment_cache:attachment_cache[need]=best_transport(msg)
        body,codec=attachment_cache[need];pin=sha256(held).digest()
        licensed,work=outside('attach',dict(static,held=held,cache=cache,pin=pin,attachment=body),go)
        heads,positions,views,recount=mixed.attach(trust,s.host,go,pin,held,cache,form)
        require(views==tuple(s.views['ordinary']) and caps.decode(licensed)[2]==heads and work==recount,'missed a real native/derived head')
        metrics=add_queries(s,(kind,B),held,licensed,views,positions,requests)
        methods[tag].update(attachment_bytes=len(body),attachment_codec=codec,tail_name_payload_bytes=len(caps.encode(msg[4])),
                            newly_opened_names=len(msg[4]),pricing=work,read=metrics,derived_held_bytes=len(licensed))
        wire_map[tag]=(form,licensed)
        print(case,size,tag,work['actual_forks'],work['migrated_forks'],metrics['response_modes'],flush=True)
    actual=native(s,'ordinary',requests);a=cold(s,'ordinary',requests,actual);require(tuple(a)==tuple(wanted(s,requests)),'native reference disagreement')
    report.update(later_size=end,later_source_receipt_sha256=sha256(authenticated.read_bytes()).hexdigest(),
                  earlier_source_receipt_sha256=sha256(physical_old.read_bytes()).hexdigest(),
                  ordinary_stock_query_total_bytes=len(best_transport(actual)[0]),later_normalized_frame_bytes=len(carry.encode(tail)),
                  epoch_clock=epoch,later_epochs=len(later),new_distinct_names=len(newfact),new_name_literal_bytes=sum(map(len,newfact)))
    def reject(label,fn):
        try:fn()
        except ValueError:report.setdefault('rejections',[]).append(label);return
        raise AssertionError('accepted bad '+label)
    held,cache=helds['mixed-256'];h=caps.decode(held);baseline=wire_map['mixed-256'][0]
    reject('future CARRY for training',lambda:mixed.begin(trust,s.host,go,'mixed',256,epoch,size,caps.encode([b'MXprior1',authenticated.read_bytes(),sig,carry.encode(frames),facts])))
    forged=caps.decode(baseline);forged[4][0]=b'wrong-genuine-name-opening'
    reject('incorrect newly born name',lambda:mixed.attach(trust,s.host,go,sha256(held).digest(),held,cache,caps.encode(forged)))
    tampered=list(h);tampered[13]=b''
    reject('rule replaced after observing future',lambda:mixed.attach(trust,s.host,go,sha256(held).digest(),caps.encode(tampered),cache,baseline))
    (root/'verified.json').write_text(json.dumps(report,indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('run','receiver'));p.add_argument('case_or_role');p.add_argument('size',type=int,nargs='?');a=p.parse_args()
    if a.action=='receiver':sys.stdout.buffer.write(caps.encode(receiver(a.case_or_role)))
    else:run(a.case_or_role,a.size)
