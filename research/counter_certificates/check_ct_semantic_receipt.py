"""Cold native and payload-bound CT lookups with a real receipt and no semantic witness key."""

import argparse
from base64 import b64encode
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from check_vindex_ct_signed import call, corpus, without_witness
from check_vindex_history import NarrowPages, rejected
from ct_semantic_index import SourceIndex, read_payload, verify_key, verify_receipt
from rfc_disk_paths import Files, Reader, Writer
from vindex_history import Gateway, verify_at_checkpoint, verify_positions


def check(args, work):
    records, labels=corpus(args.golden)
    records, labels=records[:args.count],labels[:args.count]
    size=len(records)
    keys=sorted({label for row in labels for label in row}|{'com.example.no-such-name.'})
    cuts=sorted({n for n in (3,9,size) if 0<n<=size})
    data=dict(Records=[b64encode(raw).decode() for raw in records],Cuts=cuts,Keys=keys)
    sample=call(args.fixture,'produce',args.wasm,data)
    assert tuple(tuple(items or ()) for items in sample['Mapped'])==labels
    trust=deepcopy(sample['Trust'])
    trust['Output'].pop('WitnessKey')
    policy=work/'source-and-operator-keys.json'
    policy.write_text(json.dumps(trust))
    packet=deepcopy(sample['Packet'])
    packet['Lookups']={k:without_witness(v) for k,v in packet['Lookups'].items()}
    call(args.fixture,'verify',policy,packet,valid=False)
    checked=call(args.fixture,'primary-lookup',policy,packet)
    assert len(checked['Pins'])==size+1 and set(checked['Lookups'])==set(keys)
    # No raw records, projection transcript, semantic witness key, or guest
    # executable is an input to this detached verification.
    anchor=verify_receipt(args.host,args.image_id,args.receipt)
    source=SourceIndex(records,[[key.encode() for key in row] for row in labels])
    assert anchor==source.anchor()
    original_dir=work/'original'
    original_dir.mkdir()
    with Files(original_dir,create=True) as files:
        writer=Writer(files)
        for raw in records:
            writer.append(raw)
    reads=raw_siblings=result_records=0
    with Files(original_dir) as files:
        raw_log=Reader(files)
        for pin,encoded in enumerate(checked['Pins']):
            original=bytes.fromhex(encoded)
            assert raw_log.root(pin)==original
            consistency=raw_log.consistency(pin,size)
            for name in keys:
                key=name.encode()
                claim=checked['Lookups'][name]
                anchor.check_native(claim)
                value=bytes.fromhex(claim['Value']) if claim['Value'] else None
                assert value==verify_key(anchor.native,key,source.native.open(key))
                if value is not None:
                    pages=NarrowPages(source.positions[key],lambda _:2)
                    gate=Gateway(pages.fetch,0,size,value)
                for low in sorted({0,pin//2,pin}):
                    for latest in (False,True):
                        enhanced=source.query(key,low,pin,latest)
                        result=read_payload(anchor,pin,original,key,low,pin,latest,enhanced,consistency)
                        opening=gate.prove(low,pin,latest) if value is not None else None
                        ordinals=verify_positions(value,0,size,low,pin,latest,opening)
                        payload,siblings=raw_log.disclose(ordinals,pin)
                        native=verify_at_checkpoint(value,0,size,anchor.raw,pin,original,low,pin,latest,
                                                    opening,consistency,payload,siblings)
                        wanted=tuple((p,records[p]) for p in range(low,pin) if name in labels[p])
                        assert result==native==(wanted[-1:] if latest else wanted)
                        assert len(enhanced.records)==len(result) and len(enhanced.boundaries)<=2
                        result_records+=len(result)
                        raw_siblings+=len(siblings)
                        reads+=1
    key=labels[0][0].encode()
    request=source.query(key,0,size,False)
    assert request.records
    invalid=replace(request,records=(b'changed bytes',*request.records[1:]))
    rejected(read_payload,anchor,size,anchor.raw,key,0,size,False,invalid,())
    rejected(read_payload,anchor,size,bytes(32),key,0,size,False,request,())
    rejected(read_payload,anchor,size,anchor.raw,key,0,size,False,replace(request,records=request.records[1:]),())
    rejected(anchor.check_native,dict(checked['Lookups'][keys[0]],Map=bytes(32).hex()))
    rejected(verify_receipt,args.host,'0'*64,args.receipt)
    corrupt=work/'short-receipt'
    corrupt.write_bytes(args.receipt.read_bytes()[:-5])
    rejected(verify_receipt,args.host,args.image_id,corrupt)
    return dict(records=size,distinct_keys=len(keys)-1,signed_cuts=size+1,lookups_per_protocol=reads,
                returned_records_per_protocol=result_records,native_raw_siblings=raw_siblings,
                enhanced_raw_siblings=0,image=args.image_id,receipt_bytes=args.receipt.stat().st_size,
                semantic_witness_keys=0)


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    for field in ('host','receipt','fixture','wasm','golden'):
        parser.add_argument(field,type=Path)
    parser.add_argument('--image-id',required=True,help='expected measured image from the verifier configuration')
    parser.add_argument('--count',type=int,default=19)
    config=parser.parse_args()
    with TemporaryDirectory() as scratch:
        print(json.dumps(check(config,Path(scratch)),sort_keys=True))
