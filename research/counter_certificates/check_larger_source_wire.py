"""Stress the larger strict old-issuer source and direct genesis with the same native body layouts and strong installed transports."""

import argparse
import json
from pathlib import Path
from time import perf_counter
import zstandard

from check_extension_crossover import brotli_bytes
from check_language_handoff_service import detached
import external_prefix_caps as caps
import language_handoff_service as service
import language_patch_codec as patch
import language_source_transport as split
from licensed_projection_receiver import decode
import request_dictionary_transport as conditional
import shared_window_codec as codec
import shared_window_genesis as genesis
from shared_window_service import read_questions


def run(case,c,n,kind):
    root=service.ROOT;old=root/(case+'-'+str(c)+'-'+str(n)+'-full');cls=root/(case+'-'+str(c)+'-'+str(n)+'-endorsed')
    out=root/(case+'-'+str(c)+'-'+str(n)+'-wire');out.mkdir(exist_ok=True)
    qfile=old/'request';qwire=qfile.read_bytes();q=read_questions(codec.decode(qwire));dates=json.loads((old/'producer.json').read_bytes())['dates']
    target=old/'genesis.wire' if kind=='genesis' else cls/'endorsed.wire'
    previous=target.read_bytes();raw_method=kind=='genesis'
    if raw_method:
        g=genesis.TAG+previous[3:4]+brotli_bytes(previous[4:],compress=False) if previous.startswith(b'GRB') else previous
        sig,records,wasm=genesis.unpack(g,n)
    else:
        obj=split.decode(previous) if previous.startswith(split.TAG) else decode(previous)
        obj[2]=patch.encode(obj[2]);assert patch.decode(obj[2])==(root/(case+str(c)+'-seed')/'memory.sparse').read_bytes()
        records=genesis.records(obj[9],obj[8],n-c)
    dictionaries=[conditional.dictionary(s,qwire,q) for s in (0,1)]
    prices={'previous':len(previous)};best=previous;winner='previous'
    def score(flag,data):
        nonlocal best,winner
        prices[flag]=len(data)
        if len(data)<len(best):best=data;winner=flag
    for layout in (0,1,2):
        tape=genesis.record_tape(records,layout)
        if raw_method:
            body=caps.encode([sig,tape,wasm]);tag=b'GRB'+bytes([layout]);fmt=layout
        else:
            obj[8]=layout;obj[9]=tape;body=caps.encode(obj);tag=b'QXbr';fmt=3
        score('Brotli11/'+str(layout),tag+brotli_bytes(body,compress=True))
        standard=zstandard.ZstdCompressor(level=22).compress(body)
        score('Zstd22/'+str(layout),(genesis.TAG+bytes([layout+4]) if raw_method else b'CU1')+standard)
        score('XZ9/'+str(layout),conditional.encode(body,b'',0,2,fmt))
        for s,d in enumerate(dictionaries):
            score('Brotli11-context'+str(s)+'/'+str(layout),conditional.encode(body,d,s,0,fmt))
            score('Zstd22-context'+str(s)+'/'+str(layout),conditional.encode(body,d,s,1,fmt))
    packet=out/(kind+'.wire');packet.write_bytes(best)
    t=perf_counter();ret=detached(case,kind,qfile,packet,dates,out/(kind+'-checked.json'))
    assert ret.returncode==0,ret.stderr[-850:];assert ret.stdout==(old/'gold').read_bytes()
    result=dict(best=len(best),winner=winner,tariff=prices,seconds=perf_counter()-t)
    (out/(kind+'.json')).write_text(json.dumps(result,indent=2)+'\n');print(case,kind,result,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('c',type=int);p.add_argument('n',type=int)
    p.add_argument('kind',choices=['genesis','endorsed']);x=p.parse_args();run(x.case,x.c,x.n,x.kind)
