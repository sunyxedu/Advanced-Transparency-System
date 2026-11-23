"""Compare full fanout-ordered incidence synopses, authenticated source extrema and conventional native historical postings."""

import argparse
from collections import Counter
from hashlib import sha256
from math import lgamma,log
import json
from pathlib import Path
from random import Random
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_causal_cochange_origin import HOST,public
from check_extended_source_queries import questions,native,cold
from check_named_prefix_patricia import inputs,calendar
from check_shared_window_service import wanted
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from detached_graph_read import Trust
import external_prefix_caps as caps
import ferrers_profile as codec
import ferrers_source as service
from multihead_repair_receiver import best_transport,transport
from original_extension_indexes import build_case
from packed_digit_runs import require
import checkpoint_manifest as manifests
import shared_manifest_source as carry


AREA=Path('tmp/ferrers-profile-2026-11-23');ENTRY=Path(__file__).resolve()


def isolated(action,files,links):
    with TemporaryDirectory() as td:
        d=Path(td)
        for name,value in files.items():(d/name).write_bytes(value)
        for name,p in links.items():(d/name).symlink_to(p.resolve())
        child=subprocess.run([sys.executable,ENTRY,'child',action],cwd=d,capture_output=True)
        require(child.returncode==0,child.stderr.decode(errors='replace'));return caps.decode(child.stdout)


def receive(action):
    read=lambda file:Path(file).read_bytes();trust=Trust(*caps.decode(read('trust')))
    if action=='warm':
        case=service.load_snapshot(trust,read('pin'),read('material'));return sha256(caps.encode(case.read(caps.decode(read('requests')),transport(read('packet'))))).digest()
    payload=transport(read('packet'))
    if action=='cold':payload,answers=payload
    case=service.accept(trust,Path('host').resolve(),Path('note').resolve(),payload);material=service.snapshot(case,payload)
    if action=='cold':return sha256(caps.encode(case.read(caps.decode(read('requests')),answers))).digest()
    return service.anchor(trust,material)


def stats(f):
    frequency=Counter(f.fanout);logper=(lgamma(1+f.m)-sum(lgamma(1+v) for v in frequency.values()))/log(2)
    return dict(rows=len(f.degrees),positions=f.m,incidences=sum(f.degrees),delta=f.energy,balanced_edits=f.b,changed_rows=f.q,
                hole_runs=sum(map(len,f.runs)),raw_fanout_tape_bytes=len(codec.encode_fanout(f.fanout)),
                corrections_bytes=len(codec.encode_changes(f.corrections)),rank_permutation_bits_given_fanout_histogram=round(logper,3),
                squared_displacement_bound=sum(len(h)**2 for h,a in f.corrections))


def totals(values):
    return dict((name,sum(row[name] for row in values)) for name in values[0]) if values else {}


def make(case,n,width,raw,labels,leaves,sample,trust):
    dates=calendar(case,n,width);begin=0;frames=[];matrices={k:[] for k in service.MODES};native_hashes=[];metrics=[];residual=[];rng=Random(n+width);checks=0
    fields=codec.Bits();name_bytes=0;interest=sha256()
    for end in dates:
        slab=labels[begin:end];m,_=manifests.from_leaves(trust.policy,begin,leaves[begin:end],slab);named=sorted({k for names in slab for k in names})
        positions={k:[] for k in named}
        for p,names in enumerate(slab):
            for k in set(names):positions[k].append(p)
        require([route(name) for name in named]==[k for k,_ in m.rows],'different actual source key row order')
        rows=[tuple(positions[k]) for k in named];forms,f,r=service.encodings(m.count,rows);metrics.append(stats(f));residual.append(stats(r));frames.append(m)
        native_hashes.append(b''.join(leaves[begin+j] for j,c in enumerate(f.fanout) if c));interest.update(caps.encode(rows))
        for v in f.degrees:fields.gamma(v+1)
        name_bytes+=32*len(rows)
        for method in service.MODES:
            code=forms[method];matrices[method].append([method,code]);cur=service.Frame(m,method,code)
            for i,row in enumerate(rows):
                require(cur.row(i,0,m.count)==row,'candidate failed original incidence set')
            for _ in range(24 if rows else 0):
                i=rng.randrange(len(rows));lo=rng.randrange(m.count+1);hi=rng.randrange(lo,m.count+1);last=bool(rng.getrandbits(1));gold=tuple(v for v in rows[i] if lo<=v<hi)
                require(cur.row(i,lo,hi,last)==(gold[-1:] if last else gold),'candidate failed historical raw position window');checks+=1
        begin=end
    chosen=[]
    for i in range(len(frames)):
        chosen.append(min((matrices[m][i] for m in service.MODES),key=lambda item:len(caps.encode(item))))
    matrices['per-frame-best']=chosen
    sizes={}
    for k,data in matrices.items():
        raw_data=caps.encode(data);wire,choice=best_transport(data);sizes[k]=dict(whole_epoch_fields_bytes=len(raw_data),best_transport_bytes=len(wire),transport=choice,
              tape_sha256=sha256(raw_data).hexdigest(),frame_methods=dict(Counter(x[0] for x in data)))
    base=dict(raw_records=n,raw_bytes=sum(map(len,raw)),operator_size=sample.signed_size,signed_prefix=sample.tree.at(n).root.hex(),
              authority='verified original raw operator and chronologically replayed approved mapper',policy=trust.policy.hex(),active_epochs=len(frames),
              normalized_original_bytes=len(carry.encode(frames)),common_native_group_route_bytes=name_bytes,original_degree_gamma_bytes=len(fields.data),
              common_original_positive_hash_bytes=sum(map(len,native_hashes)),sum_full_fields=totals(metrics),sum_unknown_interior_fields=totals(residual),
              actual_window_checks=checks,source_positions_sha256=interest.hexdigest(),codecs=sizes)
    return base,frames,matrices,native_hashes


def original(case,n,frames,controls,hashes,metrics):
    s=build_case(case,n);graph,trust,_,_,notes=public(case);cfg={'trust':(graph/'trust').read_bytes()};links={'host':HOST,'note':notes}
    require(tuple(frames)==carry.from_binary_job(trust,s.ordinary.job()[0]),'different true certified source manifests')
    raw=Path('tmp/large-original-source-2026-11-22')/case/str(n)/'published'/str(len(frames))/'source.receipt'
    requests=[*questions(s,'ordinary',False),*questions(s,'ordinary',True)];truth=sha256(caps.encode(wanted(s,requests))).digest();report={}
    for mode,choice in controls.items():
        package=[b'FEcover1',raw.read_bytes(),s.signature,carry.encode(frames),choice,hashes];boot,boot_c=best_transport(package)
        pin=isolated('install',dict(cfg,packet=boot),links)
        arc=service.accept(trust,HOST,notes,package);material=service.snapshot(arc,package)
        require(tuple(arc.views)==tuple(s.views['ordinary']) and pin==service.anchor(trust,material),'different installed real source')
        outputs=arc.proof(requests,s.tree,s.raw);warm,wc=best_transport(outputs);plain=caps.encode(requests)
        assert isolated('warm',dict(cfg,pin=pin,material=material,requests=plain,packet=warm),{})==truth
        all_on_wire,cc=best_transport([package,outputs]);assert isolated('cold',dict(cfg,requests=plain,packet=all_on_wire),links)==truth
        if mode=='ferrers':
            try:service.load_snapshot(trust,pin,material+b'x')
            except ValueError:pass
            else:raise AssertionError('accepted different posterior tape under the original held hash')
            bad=[list(q) for q in requests];bad[-1][-1]=bytes(32)
            try:arc.read(bad,outputs)
            except ValueError:pass
            else:raise AssertionError('accepted wrong incoming original BI root')
            changed=caps.decode(caps.encode(package));q=next(i for i,h in enumerate(changed[-1]) if h);changed[-1][q]=bytes(len(changed[-1][q]));
            try:service.accept(trust,HOST,notes,changed)
            except ValueError:pass
            else:raise AssertionError('accepted false original occurrence payload hashes')
        report[mode]=dict(source_registration_bytes=len(boot),source_codec=boot_c,warm_response_bytes=len(warm),warm_codec=wc,
                          whole_cold_bytes=len(all_on_wire),cold_codec=cc,held_encoded_index_and_original_source_bytes=len(material),source_digest=pin.hex())
    ordinary=native(s,'ordinary',requests);assert sha256(caps.encode(cold(s,'ordinary',requests,ordinary))).digest()==truth
    metrics.update(first_reader=report,real_complete_CARRY_sha256=sha256(raw.read_bytes()).hexdigest(),
                   direct_original_BI_joint_bytes=len(best_transport(ordinary)[0]),original_issued_views=len(s.views['ordinary']),
                   real_requests=len(requests),actual_returned_positions=sum(map(len,wanted(s,requests))),answer_sha256=truth.hex())


def run(case,n,widths):
    rows,labels,leaves,sample,trust,_=inputs(case,n);root=AREA/(case+str(n));root.mkdir(parents=True,exist_ok=True);report={}
    for width in widths:
        metric,frames,controls,hashes=make(case,n,width,rows,labels,leaves,sample,trust)
        if width==0 and n in (144,464):original(case,n,frames,controls,hashes,metric)
        report[width]=metric;(root/'verified.json').write_text(json.dumps(report,indent=2)+'\n')
        print(case,n,width,metric['sum_full_fields']['delta'],{m:d['best_transport_bytes'] for m,d in metric['codecs'].items()},flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action');p.add_argument('case');p.add_argument('n',type=int,nargs='?');p.add_argument('--width',type=int,nargs='+',default=[0]);a=p.parse_args()
    if a.action=='child':sys.stdout.buffer.write(caps.encode(receive(a.case)))
    else:run(a.case,a.n,a.width)
