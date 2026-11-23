"""Compare selective, partial-replay and complete-replay answers using the very same original BI receipt."""

import argparse
from hashlib import sha256
import json
import subprocess
import sys
from tempfile import TemporaryDirectory
from pathlib import Path
from time import process_time

from check_causal_cochange_origin import public
from check_extended_source_queries import native,cold
from check_lifetime_fused_source import current,queries
from check_lifetime_transpose_source import answer_hash
from check_shared_window_service import wanted
import external_prefix_caps as wire
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require
from progressive_bi_source import Batch,cold_read,read,replay_native,verify_authority
from detached_graph_read import Trust
import shared_window_genesis as genesis


AREA=Path('tmp/progressive-bi-reader-2026-11-23')


def cohort(data,kind):
    qs=queries(data)
    if kind=='standard':
        return qs
    # Early ranges ending at original record positions can coexist with a late, unrelated native key lookup.
    early=next((q for q in qs if q[5]>0 and q[6] is False),qs[-1])
    result=[]
    for e,v in enumerate(data.views['ordinary'][1:],1):
        for name in sorted(set(k for names in data.labels[:min(v.size,16)] for k in names))[:6]:
            result.append([e,v.size,v.raw,name,0,min(7,v.size),True,v.mapping])
    late=next(q for q in reversed(qs) if q[4]>0)
    return [early,*result,late]


def isolated(data,notes,mapper,questions,packet,*,reject=False):
    from dataclasses import astuple
    with TemporaryDirectory() as td:
        folder=Path(td)
        (folder/'config').write_bytes(wire.encode([astuple(data.trust),data.images['ordinary'],questions]))
        (folder/'packet').write_bytes(packet)
        for label,value in [('host',data.host),('notes',notes),('driver',mapper[0]),('wasm',mapper[1])]:
            (folder/label).symlink_to(Path(value).resolve())
        result=subprocess.run([sys.executable,str(Path(__file__).resolve()),'child'],cwd=folder,
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        require(result.returncode==0,result.stderr.decode(errors='replace'))
        if reject:
            require(result.stdout.strip()==b'rejected','accepted changed raw data or authority')
        return result.stdout.strip()


def child():
    fields,image,qs=wire.decode(Path('config').read_bytes())
    try:
        result=cold_read(Trust(*fields),image,Path('host').resolve(),Path('notes').resolve(),
                         (Path('driver').resolve(),Path('wasm').resolve()),qs,Path('packet').read_bytes())
    except ValueError:
        print('rejected')
        return
    print(answer_hash(result).hex())


def check(case,n):
    data,_,signed=current(case,n)
    _,trust,wasm,driver,notes=public(case)
    mapper=driver,wasm
    cert=data.receipts['ordinary'].read_bytes()
    image=data.images['ordinary']
    source=verify_authority(trust,image,data.host,notes,cert,signed)
    calendar=[v.size for v in data.views['ordinary'][1:]]
    results={}
    for name in ('standard','mixed'):
        qs=cohort(data,name)
        truth=tuple(wanted(data,qs))
        original=native(data,'ordinary',qs)
        require(tuple(cold(data,'ordinary',qs,original))==truth,'stock native reader mismatch')
        start=process_time()
        batch=Batch(data,qs)
        plan_cpu=process_time()-start
        fees={}
        files={}
        candidates=sorted(set(batch.tariffs)|{n})
        for h in candidates:
            for joint in (False,True):
                packet=batch.message(h,joint=joint)
                require(read(source,trust,mapper,qs,packet)==truth,'replay or native response differs at an original cut')
                standard,codec=best_transport([b'PBcold01',cert,signed,packet])
                files[str(h)+'/'+str(int(joint))]=standard
                fees[str(h)+'/'+str(int(joint))]=[len(packet),len(standard),codec]
        replayed,projection=replay_native(source,trust,notes,signed,qs,calendar,data.raw[:n],mapper)
        require(replayed==truth and tuple(projection.binary_views)==tuple(data.views['ordinary']),
                'original BI issuance or historical answers changed')
        replays=[]
        replay_files=[]
        for layout in range(3):
            value=[b'PBreplay1',cert,signed,[calendar,layout,genesis.record_tape(data.raw[:n],layout)]]
            packet,_=best_transport(value)
            require(transport(packet)==value,'lossless transport mismatch')
            replays.append(len(packet))
            replay_files.append(packet)
        result=dict(original=native_size(original),replay=min(replays),enrollment_truth=answer_hash(truth).hex(),
                    queries=len(qs),answers=sum(map(len,truth)),tariff_optimum=batch.h,planning_cpu=plan_cpu,
                    received=fees,selected=min(fees,key=lambda k:fees[k][1]))
        if name=='standard':
            expected=answer_hash(truth).hex().encode()
            choices=[files[result['selected']],replay_files[replays.index(min(replays))],files['0/1']]
            for packet in choices:
                require(isolated(data,notes,mapper,qs,packet)==expected,'isolated native source mismatch')
            bad_q=[list(q) for q in qs]
            bad_q[-1][-1]=bytes(32)
            isolated(data,notes,mapper,bad_q,choices[0],reject=True)
            bad_q=[list(q) for q in qs]
            bad_q[-1][2]=bytes(32)
            isolated(data,notes,mapper,bad_q,choices[0],reject=True)
            # Keep the genuine receipt, and change just one row without changing record lengths.
            records=list(data.raw[:n]);records[0]=records[0][:-1]+bytes([records[0][-1]^1])
            tamper=[b'PBreplay1',cert,signed,[calendar,1,genesis.record_tape(records,1)]]
            isolated(data,notes,mapper,qs,best_transport(tamper)[0],reject=True)
        print(case,n,name,result['original'],result['replay'],result['selected'],fees[result['selected']],flush=True)
        results[name]=result
    AREA.mkdir(exist_ok=True,parents=True)
    (AREA/(case+str(n)+'.json')).write_text(json.dumps(results,indent=2)+'\n')


def native_size(value):
    return len(best_transport(value)[0])


if __name__=='__main__':
    if sys.argv[1:] == ['child']:
        child()
        sys.exit()
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case',choices=('go','sabre'))
    parser.add_argument('n',type=int)
    a=parser.parse_args()
    check(a.case,a.n)
