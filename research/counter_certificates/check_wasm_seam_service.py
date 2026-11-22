"""Detached original source service over a joined singleton-WASM trace and real external signed roots."""

import argparse
from base64 import b64encode
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from check_group_native_bi import request as group_requests
from check_ct_certified_service import policy
from check_shared_window_genesis import config, inputs, SETS
from check_wasm_boundary import call,checked_roots
from checkpoint_service import State
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import group_native_bi as terminal
from packed_digit_runs import require
from rank_page_cover import Directory
from scaled_go_direct_source import CALENDAR
import scaled_go_trace_service as queries
import shared_window_codec as codec
import shared_window_genesis_head as signing
from wasm_state_profile import audit, compile_host
import wasm_boundary_wire as transport


def base(case):
    root=Path('tmp/raw-genesis-window-2026-11-22')
    return Path('tmp/go-scaled-direct-2026-11-22/installed.wire') if case=='go' else root/'sabre/128-installed'


def produce(out,case):
    folder=out/case;raw_wire=base(case).read_bytes();n=49152 if case=='go' else 128
    prices={}
    for k in (1,2,4,8):
        patches=[(folder/f'seam-{n*j//k}').read_bytes() for j in range(1,k)]
        wire,pricing=transport.pack(raw_wire,patches)
        (folder/f'direct-{k}.wire').write_bytes(wire)
        sig,rows,decoded=transport.unpack(wire,k,n)
        require(len(rows)==n and decoded==patches,'different decoded source advice')
        prices[k]=dict(**pricing,cold_response=len(wire),raw_native_advice=sum(map(len,patches)))
    (folder/'signed-prices.json').write_text(json.dumps(prices,indent=2)+'\n');return prices


def histories(case,labels,rows,t,folder):
    result=checked_roots(case,folder,labels)
    if case=='go':
        store=Path('tmp/go-scaled-direct-2026-11-22');views={i:State.decode(v) for i,v in enumerate(caps.decode((store/'views.cbor').read_bytes()))}
        names=('certified-128-dense','previous-210','mixed-256','tip-single');epochs=CALENDAR
    else:
        import binary_historical_control as conventional
        from check_signed_projection import load
        store,trust,epochs,_,_,go=config('sabre');ix=(store.parent/'final-binary_issuances.id').read_text().strip()
        anchored=conventional.verify_source(trust,ix,[store/'final-control/ordinary.receipt'],Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host'),
                                           load(store,'signed-head'),go)
        views={i:conventional.at(anchored,*v) for i,v in enumerate(load(store/'ordinary','views'))};names=SETS
    positions={}
    for i,group in enumerate(labels):
        for k in set(group):positions.setdefault(k,[]).append(i)
    profile='go49152' if case=='go' else 'sabre';stats={}
    for name in names:
        if case=='go':q,gold=group_requests(profile,name)
        else:q,gold,_=inputs(case,'ordinary',name)
        pins=queries.validate(views,q);require(all(t.at(n).root==h for n,h in pins.items()),'different original raw input root')
        got=queries.truth(positions,rows,q);require([sha256(caps.encode(v)).digest() for v in got]==gold,'wrong direct signed original answer')
        packet=(Path('tmp/native-BI-groups-2026-11-22')/profile/name/'nearest-mixed').read_bytes()
        cached,_=terminal.read(views,q,codec.decode(packet),calendar=epochs)
        require(cached==got,'a warm native query disagrees with verified seam-authenticated records')
        stats[name]=dict(requests=len(q),additional_query_response_if_already_cached=0,
                         later_warm_native_packet_when_holding_roots=len(packet),answer_bytes=sum(len(v) for a in got for _,v in a))
    return dict(**result,actual_queries=stats)


def detached(out,case,k,*,original_serial=False):
    folder=out/case;_,trust,_,wasm,original_host,go=config(case);n=49152 if case=='go' else 128
    packet=(folder/f'direct-{k}.wire').read_bytes();t0=perf_counter();sig,rows,patches=transport.unpack(packet,k,n)
    tree=Directory(TreeHash,True)
    for r in rows:tree.append_leaf(TreeHash.leaf(r))
    signed,siblings,_=signing.read(trust.origin,tree.at(n),sig,go);source_seconds=perf_counter()-t0
    with TemporaryDirectory(dir=out) as scratch:
        s=Path(scratch)
        setup=perf_counter()
        if not original_serial:
            # Regenerate the observer from the originally held module, independently of source/provider files.
            audit(wasm,s,trust.policy.hex())
            local=compile_host(s)
        else:local={'mode':'existing original runner','sha256':sha256(original_host.read_bytes()).hexdigest()}
        local_setup=perf_counter()-setup
        (s/'rows.json').write_text(json.dumps([b64encode(r).decode() for r in rows],separators=(',',':')))
        (s/'external-proof').write_bytes(caps.encode(sig))
        for i,proof in enumerate(patches,1):(s/f'seam-{n*i//k}').write_bytes(proof)
        started=perf_counter()
        if original_serial:
            require(k==1,'this original baseline uses one persistent original WASM runner')
            labels=[]
            with policy(original_host,wasm,trust.policy) as project:
                for i in range(0,n,256):labels.extend(project(rows[i:i+256]))
            checked={'workers':1,'mode':'unmodified persistent singleton public mapper'}
        else:
            call(out,case,'verify',k,directory=s,executable=s/'reader',module=wasm)
            checked=json.loads((s/f'verify-{k}.json').read_bytes());labels=[[v.encode() for v in ls] for ls in json.loads((s/f'verify-labels-{k}.json').read_bytes())]
        mapper_io_seconds=perf_counter()-started
        join=perf_counter();service=histories(case,labels,rows,tree,s);check_seconds=perf_counter()-join
    duration=perf_counter()-t0
    report=dict(workers=k,cold_response=len(packet),signed_size=signed,signed_siblings=siblings,original_rows=n,
                raw_decode_hash_seconds=source_seconds,checked_VM=checked,complete_historical_service=service,
                mapper_and_process_IO_seconds=mapper_io_seconds,independent_history_and_cold_checks_seconds=check_seconds,
                measured_end_to_end_excluding_one_time_verifier_setup_seconds=duration-local_setup,
                local_verifier_build_and_audit_seconds=local_setup,total_including_local_setup_seconds=duration,locally_built_verifier=local)
    filename='original-serial-service.json' if original_serial else f'detached-{k}.json'
    (folder/filename).write_text(json.dumps(report,indent=2)+'\n');return report


if __name__=='__main__':
    cli=argparse.ArgumentParser();cli.add_argument('mode',choices=('produce','detached','baseline'));cli.add_argument('case',choices=('sabre','go'));cli.add_argument('out',type=Path)
    cli.add_argument('--workers',type=int,default=8);a=cli.parse_args();o=a.out.resolve()
    if a.mode=='produce':print(produce(o,a.case))
    else:
        serial=a.mode=='baseline';d=detached(o,a.case,1 if serial else a.workers,original_serial=serial)
        print(a.case,d['workers'],d['cold_response'],d['complete_historical_service'])
