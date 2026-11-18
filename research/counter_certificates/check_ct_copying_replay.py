"""Check two separate official mapper processes and local ML-DSA approvals at historical raw roots."""

import argparse
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path

from check_ct_balance_log import raw_block, signed_pins
from check_ct_certified_service import policy
from check_vindex_history import rejected
from ct_copying_replay import Archive, Context, read
from rank_page_batches import MLDSA44


def check(reader, wasm, fixture, blocks, bits):
    raw = [r for block in blocks for r in raw_block(block)]
    mapper = sha256(wasm.read_bytes()).digest()
    with policy(reader,wasm,mapper) as source:
        labels = source(raw)
    cuts = list(range(1,len(raw)+1))
    pins, keys, issuer = signed_pins(fixture,wasm,raw,labels,cuts,include_issuer=True)
    cfg = Context(issuer,mapper,bits)
    scheme = MLDSA44()
    public,secret = scheme.new_key()
    reads = old_from_later = 0
    with policy(reader,wasm,mapper) as producer, policy(reader,wasm,mapper) as independent:
        archive, auditor = Archive(cfg,producer), Archive(cfg,independent)
        for tick in range(len(raw)+1):
            if tick:
                archive.append(raw[tick-1])
                auditor.append(raw[tick-1])
            state = archive.state
            signature = auditor.approve(state,pins[tick],scheme,secret)
            rejected(auditor.approve,replace(state,raw=bytes(32)),pins[tick],scheme,secret)
            # Exercise each original cut as soon as it is published; at the end use
            # the latest independently signed map to open all old issued raw pins.
            covered = range(tick+1) if tick == len(raw) else [tick]
            for pin in covered:
                for key in keys:
                    for lo in {0,pin//2,pin}:
                        hits = tuple((p,raw[p]) for p in range(lo,pin) if key in labels[p])
                        for latest in (False,True):
                            evidence = archive.evidence(pin,key,lo,pin,latest)
                            result = read(cfg,state,scheme,public,signature,pin,pins[pin],key,lo,pin,
                                          latest,evidence)
                            assert result == (hits[-1:] if latest else hits)
                            reads += 1
                            old_from_later += int(pin<tick)
            if tick == len(raw):
                rejected(read,replace(cfg,mapper=bytes(32)),state,scheme,public,signature,
                         pin,pins[pin],key,lo,pin,latest,evidence)
                rejected(read,cfg,state,scheme,public,signature,pin,bytes(32),key,lo,pin,latest,evidence)
    return dict(records=len(raw),pins=len(pins),keys=len(keys),queries=reads,
                queries_from_later_map=old_from_later,approval=scheme.name.decode(),mapper=mapper.hex(),
                zero_key=sum(not x for x in labels),multi_key=sum(len(set(x))>1 for x in labels))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for name in ("reader","wasm","fixture"):
        p.add_argument(name,type=Path)
    p.add_argument("blocks",nargs="+",type=Path)
    p.add_argument("--bits",type=int,default=8)
    p.add_argument("--output",type=Path)
    a = p.parse_args()
    result = check(a.reader,a.wasm,a.fixture,a.blocks,a.bits)
    if a.output:
        a.output.write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result))
