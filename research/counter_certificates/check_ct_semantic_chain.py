"""Cold old-checkpoint queries from genuine raw-block proofs and composed native VIndex steps."""

import argparse
from base64 import b64encode
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from check_vindex_ct_signed import call, corpus, without_witness
from check_vindex_history import rejected
from ct_semantic_epoch import CountedSource, read_counted, verify_aggregate, verify_steps
from ct_semantic_index import SourceIndex, verify_key
from rfc_catalog_query import consistency_path


def check(args,work):
    records,names=corpus(args.golden)
    if args.short:
        stages=('first','repeat')
        records,names=records[:1]*2,names[:1]*2
    else:
        stages=('first','repeat','grow','sparse')
        records,names=records[:1]*2+records+records[:1],names[:1]*2+names+names[:1]
    steps=[args.epochs/(name+'.receipt') for name in stages]
    expected=verify_steps(args.host,args.step_id,steps)
    aggregate=verify_aggregate(args.host,args.chain_id,args.aggregate)
    assert aggregate==expected
    rejected(verify_steps,args.host,args.step_id,steps[1:])
    rejected(verify_steps,args.host,args.step_id,steps[::-1])
    rejected(verify_aggregate,args.host,args.step_id,args.aggregate)
    source=SourceIndex(records,[[k.encode() for k in row] for row in names])
    counted=CountedSource(source)
    assert (aggregate.size,aggregate.raw,aggregate.native,aggregate.counted)==(
        len(records),source.raw.root(),source.native.root,counted.map.root)
    keys=sorted({k for r in names for k in r}|{'com.example.no-such-name.'})
    request=dict(Records=[b64encode(r).decode() for r in records],Cuts=sorted({1,2,len(records)}),Keys=keys)
    bundle=call(args.fixture,'produce',args.wasm,request)
    trust=deepcopy(bundle['Trust'])
    trust['Output'].pop('WitnessKey')
    policy=work/'independent-trust'
    policy.write_text(json.dumps(trust))
    packet=bundle['Packet']
    packet['Lookups']={k:without_witness(raw) for k,raw in packet['Lookups'].items()}
    checked=call(args.fixture,'primary-lookup',policy,packet)
    openings=0
    cut=source.raw.at(len(records))
    for pin,encoded in enumerate(checked['Pins']):
        original=bytes.fromhex(encoded)
        assert original==source.raw.at(pin).root
        consistency=consistency_path(cut,pin)
        for name in keys:
            k=name.encode()
            claim=checked['Lookups'][name]
            assert claim['Size']==aggregate.size and claim['From']==0 and bytes.fromhex(claim['Map'])==aggregate.native
            assert bytes.fromhex(claim['Source'])==aggregate.raw
            assert verify_key(aggregate.native,k,source.native.open(k))==(
                bytes.fromhex(claim['Value']) if claim['Value'] else None)
            for low in {0,pin//2,pin}:
                for latest in (True,False):
                    ev=counted.query(k,low,pin,latest)
                    result=read_counted(aggregate,pin,original,k,low,pin,latest,ev,consistency)
                    expected=tuple((i,records[i]) for i in range(low,pin) if name in names[i])
                    assert result==(expected[-1:] if latest else expected)
                    openings+=1
    k=names[0][0].encode()
    n=len(records)
    evidence=counted.query(k,0,n,False)
    rejected(read_counted,aggregate,n,aggregate.raw,k,0,n,False,replace(evidence,count=evidence.count+1),())
    rejected(read_counted,aggregate,n,aggregate.raw,k,0,n,False,replace(evidence,posting=bytes(32)),())
    return dict(transitions=len(stages),records=n,signed_cuts=len(checked['Pins']),historical_reads=openings,
                individual_receipt_bytes=sum(p.stat().st_size for p in steps),aggregate_bytes=args.aggregate.stat().st_size,
                semantic_witness_keys=0)


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for field in ('host','epochs','aggregate','fixture','wasm','golden'):
        p.add_argument(field,type=Path)
    p.add_argument('--short',action='store_true')
    p.add_argument('--step-id',required=True)
    p.add_argument('--chain-id',required=True)
    args=p.parse_args()
    with TemporaryDirectory() as tmp:
        print(json.dumps(check(args,Path(tmp)),sort_keys=True))
