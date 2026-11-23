"""Check genuine earlier and terminal source attestations and detached cold historical reads for the hot-digit portfolio."""

import argparse
from bisect import bisect_right
from hashlib import sha256
import json
from pathlib import Path

from check_extended_source_queries import questions
from check_four_slot_authority import served
from check_four_slot_workloads import OUT as CONTROL
from check_named_prefix_patricia import calendar,inputs,trace
from check_shared_window_service import wanted
import external_prefix_caps as caps
from measure_hot_digit_history import OUT,OFFLINE,POLICIES,compile_layout
from multihead_repair_receiver import best_transport
from named_prefix_patricia import Archive,Layout,LEXICAL
import named_patricia_source as src
from original_extension_indexes import build_case
from packed_digit_runs import require
import shared_manifest_source as carry


def materialize(base,mode):return compile_layout(base,mode)[0]


def stock(case,n,axes,policies):
    rows,labels,leaves,sample,trust,_=inputs(case,n);dates=calendar(case,n,0)
    manifests,edits,expected,parts,facts=trace(labels,leaves,sample,trust,dates);original=build_case(case,n)
    require(list(expected)==original.views['ordinary'],'different independent calendar or native roots')
    area=OUT/(case+str(n)+'-stock');area.mkdir(parents=True,exist_ok=True)
    receipt=(Path('tmp/large-original-source-2026-11-22')/case/str(n)/'published'/str(len(dates))/'source.receipt').read_bytes()
    before_path=Path('tmp/recursive-source-2026-11-20')/('source-'+case)/'2'/'source.receipt'
    first_size=dates[1];early_sig=Path('tmp/causal-cochange-origin-2026-11-23')/(case+str(first_size))/'early.signature'
    if not early_sig.exists():early_sig=Path('tmp/horizon-projection-2026-11-21')/case/'signed-head'
    number=len({k for m in manifests[:2] for k,_ in m.rows});early_signature=caps.decode(early_sig.read_bytes())
    for axis in axes:
        prefix=0 if axis=='hash' else LEXICAL;layout=Layout(prefix);base=Archive(layout)
        for change in edits:base.append(change)
        data=caps.encode([b'NPsrc001',receipt,original.signature,carry.encode(manifests),facts if prefix else []])
        early_wire=caps.encode([b'NPsrc001',before_path.read_bytes(),early_signature,carry.encode(manifests[:2]),facts[:number] if prefix else []])
        early,prior=src.authorize(layout,trust,original.host,original.notes,early_wire)
        require(list(prior)==expected[:3] and prior[-1].size==first_size,'incorrect independent early source issuance')
        for mode in policies:
            db=materialize(base,mode);early_db=materialize(early,mode)
            matches=[db.root(i)==early_db.root(i) for i in range(3)]
            if mode not in OFFLINE:require(all(matches),'a future source release changed a causal past root')
            results={}
            for cohort,popular in (('sparse',False),('popular',True)):
                req=questions(original,'ordinary',popular);gold=wanted(original,req);packets=[]
                for e,pin,raw,key,lo,hi,last,held in req:
                    history=parts.get(key,());i=bisect_right(history,e,key=lambda x:x[0]);p=history[i-1][1] if i else None
                    q=key,pin,raw,lo,hi,last;packets.append(src.response(db,e,q,p,sample.tree.at(expected[e].size),rows))
                warm,warm_codec=best_transport(packets);cold,cold_codec=best_transport([data,packets])
                path=area/(axis+'-'+mode+'-'+cohort+'.cold');path.write_bytes(cold)
                views,roots,answers=served(trust,original.host,original.notes,prefix,mode,req,path.read_bytes(),materialize=materialize)
                require(list(views)==expected and roots==[db.root(i) for i in range(len(expected))] and answers==gold,
                        'wrong certified chronological full-window or latest query')
                if mode=='plain' and cohort=='sparse':
                    file=CONTROL/(case+str(n)+'-certified')/(axis+'-radix4.cold')
                    require(file.read_bytes()==cold,'stock cold envelope differs on identical flat radius and requests')
                if mode=='insured' and cohort=='sparse':
                    bad=[list(row) for row in req];bad[-1][-1]=bytes(32)
                    try:served(trust,original.host,original.notes,prefix,mode,bad,cold,materialize=materialize)
                    except ValueError:pass
                    else:raise AssertionError('accepted an incorrect original held root')
                results[cohort]=dict(queries=len(req),warm=len(warm),cold=len(cold),warm_codec=warm_codec,cold_codec=cold_codec,
                    answers=sha256(caps.encode(answers)).hexdigest(),cold_sha256=sha256(cold).hexdigest())
            out=dict(verified_raw=n,stock_receipt_sha=sha256(receipt).hexdigest(),stock_receipt_bytes=len(receipt),
                genuine_earlier_size=first_size,early_receipt_sha=sha256(before_path.read_bytes()).hexdigest(),
                causal=mode not in OFFLINE,historical_early_roots_equal=matches,source_packet=len(data),queries=results,
                new_root_sequence=sha256(b''.join(db.root(i) for i in range(len(expected)))).hexdigest())
            (area/(axis+'-'+mode+'.json')).write_text(json.dumps(out,indent=2)+'\n')
            print(case,axis,mode,{c:(v['warm'],v['cold']) for c,v in results.items()},flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int)
    p.add_argument('--axes',nargs='+',choices=('hash','lex'),default=['hash','lex'])
    p.add_argument('--policies',nargs='+',choices=POLICIES,default=['plain','insured','insured-repeat','oracle','sha-opt'])
    a=p.parse_args();stock(a.case,a.n,a.axes,a.policies)
