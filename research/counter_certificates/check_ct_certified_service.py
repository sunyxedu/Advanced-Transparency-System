"""Test the certified publisher, delayed receipts, and independent real mapper replay during the lag."""

import argparse
from base64 import b64encode
from collections import Counter
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from check_vindex_ct_signed import call, corpus, without_witness
from check_vindex_history import rejected
from ct_certified_service import CoveredRange, OriginalRange, Service, read
from ct_semantic_epoch import GENESIS, verify_aggregate
from ct_semantic_index import MAPPER


@contextmanager
def policy(binary, wasm, expected=MAPPER):
    with subprocess.Popen([binary,'project',wasm,expected.hex()],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as proc:
        def project(rows):
            proc.stdin.write(json.dumps([b64encode(r).decode() for r in rows])+'\n')
            proc.stdin.flush()
            msg=proc.stdout.readline()
            if not msg:
                raise RuntimeError('reader mapper stopped')
            return [tuple(k.encode() for k in names or ()) for names in json.loads(msg)]
        try:
            yield project
        finally:
            proc.stdin.close()
    assert proc.returncode==0


def cases(service,checked,records,labels,names,project,metrics):
    state=service.store.state
    for pin,raw in enumerate(checked['Pins']):
        root=bytes.fromhex(raw)
        assert service.store.raw.at(pin).root==root
        for name in names:
            key=name.encode()
            for low in {0,pin//2,pin}:
                for latest in (False,True):
                    packet=service.evidence(pin,key,low,pin,latest)
                    result=read(state,pin,root,key,low,pin,latest,packet,project)
                    want=tuple((i,records[i]) for i in range(low,pin) if name in labels[i])
                    assert result==(want[-1:] if latest else want)
                    if type(packet) is CoveredRange:
                        metrics['indexed_only' if packet.clear is None else 'replayed_tail']+=1
                        if packet.clear is not None:
                            assert len(packet.clear.records)==pin-max(low,state.size)
                    else:
                        metrics['direct_last_match']+=1
                        assert latest and packet.first==want[-1][0]
                    if pin in (0,1,2,19,22) and not latest:
                        original=service.evidence(pin,key,low,pin,latest,raw_only=True)
                        assert read(GENESIS,pin,root,key,low,pin,latest,original,project)==result
                        metrics['raw_only_checks']+=1


def exercise(a,work):
    r,k=corpus(a.golden)
    records=r[:1]*2+r+r[:1]
    labels=k[:1]*2+k+k[:1]
    used_keys=sorted({key for row in labels for key in row}|{'com.example.absent.'})
    bundle=call(a.fixture,'produce',a.wasm,dict(Records=[b64encode(v).decode() for v in records],Cuts=[1,2,21,22],Keys=used_keys))
    trust=deepcopy(bundle['Trust'])
    trust['Output'].pop('WitnessKey')
    cfg=work/'local-trust'
    cfg.write_text(json.dumps(trust))
    packet=bundle['Packet']
    packet['Lookups']={k:without_witness(v) for k,v in packet['Lookups'].items()}
    checked=call(a.fixture,'primary-lookup',cfg,packet)
    final=verify_aggregate(a.host,a.chain_id,a.epochs/'chain-full.receipt')
    assert checked['Pins'][-1]==final.raw.hex()
    stages=[('first',0,1,'one'),('repeat',1,2,'one'),('grow',2,21,'all'),('sparse',21,22,'one')]
    metrics=Counter()
    with policy(a.reader,a.wasm) as local_mapper:
        for order in (('sparse','grow','first','repeat'),('repeat','first','grow','sparse')):
            service=Service(a.host,a.source_id,a.step_id)
            assert service.append_raw(0,records[:4])==4
            assert service.append_raw(2,records[2:])==len(records)
            assert service.append_raw(0,records)==len(records)
            rejected(service.append_raw,2,(b'other',))
            assert service.writer.state==GENESIS and not service.store.by_key
            cases(service,checked,records,labels,[used_keys[0],k[0][0]],local_mapper,metrics)
            for name,lo,hi,local in stages:
                block=[tuple(s.encode() for s in row) for row in labels[lo:hi]]
                raw=records[lo:hi]
                proof=a.ready/(local+'.succinct')
                tape=service.prepare(lo,raw,block,proof)
                assert tape==(a.epochs/(name+'.input')).read_bytes()
                assert service.prepare(lo,raw,block,proof)==tape
            assert service.store.state==GENESIS and len(service.store.records)==22
            rejected(service.prepare,0,r,[[s.encode() for s in row] for row in k],a.ready/'all.succinct')
            rejected(service.prepare,22,r[:1],[[]],a.ready/'one.succinct')
            rejected(service.accept,a.ready/'one.succinct')
            assert len(service.store.records)==22
            seen=set()
            for stage in (*order,None):
                if service.store.state.size not in seen:
                    seen.add(service.store.state.size)
                    cases(service,checked,records,labels,[used_keys[0],k[0][0],k[-1][-1]],local_mapper,metrics)
                if stage is not None:
                    service.accept(a.epochs/(stage+'.receipt'))
            assert service.store.state==final and not service.pending and service.accept(a.epochs/'first.receipt')==0
            assert service.prepare(0,r[:1],[[key.encode() for key in k[0]]],a.ready/'one.succinct') is None
            assert service.store.raw is service.writer.raw and service.writer.lists is service.store.by_key
            # A shortened raw latest range needs a genuine local hit, even when raw data is authentic.
            short=service._range(22,21,22)
            rejected(read,GENESIS,22,final.raw,b'com.example.absent.',0,22,True,short,local_mapper)
            missing=service.evidence(22,k[0][0].encode(),0,22,False)
            rejected(read,GENESIS,22,final.raw,k[0][0].encode(),0,22,False,missing,local_mapper)
    return dict(metrics,source_records=len(records),final_size=final.size,publication_orders=2)


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for n in ('host','reader','ready','epochs','fixture','wasm','golden'):
        p.add_argument(n,type=Path)
    for n in ('source-id','step-id','chain-id'):
        p.add_argument('--'+n,required=True)
    args=p.parse_args()
    with TemporaryDirectory() as tmp:
        print(json.dumps(exercise(args,Path(tmp)),sort_keys=True))
