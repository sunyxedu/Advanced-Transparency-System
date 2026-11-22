"""Verify a length-before-each-record raw transport without writing the full table of record lengths."""

import json
from hashlib import sha256
from pathlib import Path
import zstandard

from bench_temporal_native_source import ROOT,inputs
from check_shared_window_genesis import config
import external_prefix_caps as caps
import shared_window_codec as codec
import shared_window_genesis as genesis
from shared_window_service import read_questions
from temporal_replay_reader import read


def run():
    _,trust,_,wasm,reader,go=config('go')
    calendar,wire,req,gold=inputs('large','ordinary','tip-single')
    ev,rows,code=genesis.unpack(wire.read_bytes(),calendar[-1])
    body=caps.encode([ev,genesis.record_tape(rows,1),code])
    new=ROOT/'go49152-recordwise.wire'
    new.write_bytes(genesis.TAG+bytes([5])+zstandard.ZstdCompressor(level=19).compress(body))
    del body,rows
    q=read_questions(codec.decode(req.read_bytes()));result={}
    for mode in ('private','sha'):
        cap=32 if mode=='sha' else 16
        proof=ROOT/('large-ordinary-tip-single-'+mode+str(cap)+'.reorder')
        actual,cost=read(trust,'ordinary',calendar,q,new,reader,wasm,go,conditioned=True,remote=(proof,mode,cap,False))
        assert [sha256(caps.encode(v)).digest() for v in actual]==caps.decode(gold.read_bytes())
        assert cost['layout2_length_spool_bytes']==cost['spill_file_bytes']==0
        result[mode]=dict(wire=new.stat().st_size,source_only_legacy=wire.stat().st_size,
                          advice=proof.stat().st_size,**cost)
    return result


if __name__=='__main__':
    r=run();(ROOT/'recordwise.json').write_text(json.dumps(r,indent=2,sort_keys=True)+'\n')
    print({k:v['wire']+v['advice'] for k,v in r.items()})
