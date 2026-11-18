"""Verify published Go checksum samples, project a local log, and check policy-isolated epoch receipts."""

import argparse
from base64 import b64decode, b64encode
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from check_vindex_ct_signed import call, without_witness
from check_vindex_history import rejected
from ct_semantic_epoch import Archive, CountedSource, read_counted, verify_aggregate, verify_steps
from ct_semantic_index import MAPPER, Anchor, SourceIndex, read_payload, verify_receipt
from rfc_catalog_query import consistency_path


def data(args):
    verified=subprocess.check_output([args.input_verifier,'verify'],input=args.linked.read_bytes())
    originals=json.loads(verified)
    raw=tuple(b64decode(r['Text']) for r in originals)
    names=tuple(r['Module'].split('@')[0] for r in originals)
    rows=(*raw,raw[0]+raw[1],b'golang.org/x/demo v0.0.0-20201010101010-012345abcdef h1:testing\n')
    keys=(*(tuple([k]) for k in names),tuple(sorted(names[:2])),())
    return rows,keys,tuple(r['Index'] for r in originals)


def signed(args,work,rows,keys):
    query_keys=sorted({k for ks in keys for k in ks}|{'example.org/absent'})
    request=dict(InputOrigin='research.example/go-checksums',Records=[b64encode(r).decode() for r in rows],
                 Cuts=sorted({1,len(rows)}),Keys=query_keys)
    bundle=call(args.fixture,'produce',args.wasm,request)
    assert tuple(tuple(k or ()) for k in bundle['Mapped'])==keys
    assert bundle['Trust']['MapperSHA']==args.policy
    trust=deepcopy(bundle['Trust'])
    trust['Output'].pop('WitnessKey')
    policy=work/'input-policy'
    policy.write_text(json.dumps(trust))
    packet=bundle['Packet']
    packet['Lookups']={k:without_witness(raw) for k,raw in packet['Lookups'].items()}
    call(args.fixture,'verify',policy,packet,valid=False)
    return call(args.fixture,'primary-lookup',policy,packet),query_keys


def run(args,work):
    policy=bytes.fromhex(args.policy)
    assert sha256(args.wasm.read_bytes()).digest()==policy and len(policy)==32
    rows,names,ids=data(args)
    keys=tuple(tuple(k.encode() for k in ks) for ks in names)
    source=SourceIndex(rows,keys)
    local=args.journal.read_bytes()
    assert Anchor.journal(local,policy)==source.anchor()
    checks=0
    if args.prepare:
        target=args.prepare
        target.mkdir(parents=True,exist_ok=True)
        epochs=Archive(policy)
        all_steps=[]
        for name in ('first','second'):
            tape,old,new,_=epochs.prepare(rows,keys,local)
            claim=b'CTSTEP02'+policy+old.encode()+new.encode()
            (target/(name+'.input')).write_bytes(tape)
            (target/(name+'.expected')).write_bytes(claim)
            all_steps.append(claim)
        (target/'chain.input').write_bytes(struct.pack('<I',len(all_steps))+b''.join(all_steps))
    if args.receipt:
        anchor=verify_receipt(args.host,args.source_id,args.receipt,policy)
        assert anchor==source.anchor()
        rejected(verify_receipt,args.host,args.source_id,args.receipt,MAPPER)
        checked,queries=signed(args,work,rows,names)
        head=source.raw.at(len(rows))
        for pin,h in enumerate(checked['Pins']):
            root=bytes.fromhex(h)
            assert source.raw.at(pin).root==root
            for k in queries:
                anchor.check_native(checked['Lookups'][k])
                for low in {0,pin//2,pin}:
                    for latest in (False,True):
                        ev=source.query(k.encode(),low,pin,latest)
                        output=read_payload(anchor,pin,root,k.encode(),low,pin,latest,ev,consistency_path(head,pin))
                        wanted=tuple((i,rows[i]) for i in range(low,pin) if k in names[i])
                        assert output==(wanted[-1:] if latest else wanted)
                        checks+=1
    chain_reads=0
    if args.aggregate:
        state=verify_aggregate(args.host,args.chain_id,args.aggregate,policy)
        assert state==verify_steps(args.host,args.step_id,[args.epochs/'first.receipt', args.epochs/'second.receipt'],policy)
        rejected(verify_aggregate,args.host,args.chain_id,args.aggregate,MAPPER)
        rows=rows*2
        names=names*2
        source=SourceIndex(rows,keys*2)
        counted=CountedSource(source)
        assert (state.size,state.raw,state.native,state.counted)==(len(rows),source.raw.root(),source.native.root,counted.map.root)
        checked,queries=signed(args,work,rows,names)
        head=source.raw.at(len(rows))
        for pin,h in enumerate(checked['Pins']):
            root=bytes.fromhex(h)
            assert root==source.raw.at(pin).root
            for k in queries:
                assert checked['Lookups'][k]['Map']==state.native.hex()
                for low in {0,pin//2,pin}:
                    for latest in (False,True):
                        ev=counted.query(k.encode(),low,pin,latest)
                        result=read_counted(state,pin,root,k.encode(),low,pin,latest,ev,consistency_path(head,pin))
                        wanted=tuple((i,rows[i]) for i in range(low,pin) if k in names[i])
                        assert result==(wanted[-1:] if latest else wanted)
                        chain_reads+=1
    return dict(real_sumdb_positions=ids,policy=args.policy,independent_source_reads=checks,
                composed_epoch_reads=chain_reads,semantic_witness_keys=0)


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for f in ('linked','input_verifier','wasm','fixture','journal','host'):
        p.add_argument(f,type=Path)
    for f in ('prepare','receipt','aggregate','epochs'):
        p.add_argument('--'+f,type=Path)
    for f in ('source-id','step-id','chain-id'):
        p.add_argument('--'+f)
    p.add_argument('--policy',required=True)
    a=p.parse_args()
    with TemporaryDirectory() as tmp:
        print(json.dumps(run(a,Path(tmp)),sort_keys=True))
