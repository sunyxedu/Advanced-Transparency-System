"""A fully retained client can serve future windows locally; charge its raw file, name/position table and held-root state."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from time import perf_counter

from check_shared_window_genesis import config
from checkpoint_service import State
from compact_manifest_projection import natural
from ct_cold_disclosure import TreeHash
from ct_semantic_index import key_bytes, varint
import external_prefix_caps as caps
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import Directory
from scaled_go_direct_source import CALENDAR,SIZE
import scaled_go_trace_service as service
import shared_window_codec as codec
import shared_window_genesis as replay
from shared_window_service import read_questions


def anchor(raw,index):
    return sha256(b'GoTraceCache1'+sha256(raw).digest()+sha256(index).digest()).digest()


def encode(positions,views):
    tape=bytearray()
    previous=b''
    for k in sorted(k for k,items in positions.items() if items):
        shared=0
        while shared<min(len(previous),len(k)) and previous[shared]==k[shared]: shared+=1
        tape.extend(varint(shared)+varint(len(k)-shared)+k[shared:]+varint(len(positions[k])))
        last=-1
        for p in positions[k]:
            tape.extend(varint(p-last-1));last=p
        previous=k
    return codec.encode([b'GCache01',bytes(tape),b''.join(v[2] for _,v in sorted(views.items()))])[0]


def restore(trusted,raw,index):
    require(anchor(raw,index)==trusted,'different previously validated local cache')
    tag,tape,heads=codec.decode(index)
    require(tag==b'GCache01' and len(heads)==32*(1+len(CALENDAR)),'wrong native local view calendar')
    _,rows,_=replay.unpack(raw,SIZE)
    t=Directory(TreeHash,True)
    for row in rows:t.append_leaf(TreeHash.leaf(row))
    views={i:State(n,t.at(n).root,heads[i*32:(i+1)*32]) for i,n in enumerate((0,*CALENDAR))}
    r=Reader(tape)
    positions={};last_key=b''
    while r.at<len(tape):
        shared=natural(r);suffix=r.take(natural(r))
        require(shared<=len(last_key),'invalid shared module prefix')
        k=last_key[:shared]+suffix
        count=natural(r)
        require(key_bytes(k) and k>last_key and 0<count<=SIZE,'invalid cached original key')
        ps=[];last=-1
        for _ in range(count):
            last+=natural(r)+1
            require(last<SIZE,'cached original position outside signed source')
            ps.append(last)
        positions[k]=ps;last_key=k
    return rows,t,views,positions


def install(out):
    _,trust,_,wasm,reader,go=config('go')
    declared=[State.decode(v) for v in caps.decode((out/'views.cbor').read_bytes())]
    held=[State.decode(v) for v in caps.decode((out/'certified-views.cbor').read_bytes())]
    require(declared[:len(held)]==held,'mismatched original native input')
    # No future query keys are supplied. The client learns every position from the genuine approved source.
    audit=[[i,v.size,v.raw,b'local-cache-unqueried',v.size,v.size,True,v.mapping] for i,v in enumerate(declared)]
    raw=(out/'installed.wire').read_bytes();captured={};memo={}
    start=perf_counter()
    results,work=replay.read(trust,'ordinary',CALENDAR,audit,raw,reader,wasm,go,observed_views=captured,
                             retained_records=memo,transport_batch=256)
    require(all(not answer for answer in results) and len(captured)==len(declared),'invalid completed local trace')
    index=encode(memo['positions'],captured)
    (out/'client-cache.index').write_bytes(index)
    seal=anchor(raw,index)
    (out/'client-cache.held').write_bytes(seal)
    stats=dict(raw_wire=len(raw),semantic_index_and_native_roots=len(index),held_cache_digest=len(seal),
               total_persisted=len(raw)+len(index)+len(seal),source_work=work,key_names=sum(bool(v) for v in memo['positions'].values()),
               stored_positions=sum(map(len,memo['positions'].values())),source_and_freeze_seconds=perf_counter()-start)
    (out/'cache-install.json').write_text(json.dumps(stats,indent=2)+'\n')
    return stats


def read_local(out):
    sealed=(out/'client-cache.held').read_bytes();raw=(out/'installed.wire').read_bytes();index=(out/'client-cache.index').read_bytes()
    start=perf_counter();rows,tree,views,positions=restore(sealed,raw,index);elapsed=perf_counter()-start
    result={}
    for name in ('certified-128-dense','previous-210','mixed-256','tip-single'):
        where=out/name;q=read_questions(codec.decode((where/'request').read_bytes()));golden=caps.decode((where/'golden').read_bytes())
        begin=perf_counter();pins=service.validate(views,q)
        require(all(tree.at(n).root==h for n,h in pins.items()),'different cached original raw checkpoint')
        answers=service.truth(positions,rows,q);duration=perf_counter()-begin
        require([sha256(caps.encode(v)).digest() for v in answers]==golden,'different fully cached native answer')
        result[name]=dict(queries=len(q),additional_server_response_bytes=0,native_program_invocations=0,
                          returned_bytes=sum(len(v) for a in answers for _,v in a),query_seconds=duration)
    for f in (lambda:restore(sealed,raw,index+bytes(1)),lambda:restore(sealed,raw+bytes(1),index)):
        try:f()
        except ValueError:pass
        else:raise AssertionError('accepted altered checked record cache')
    state=dict(local_load_seconds=elapsed,rehydrated_perfect_digests=sum(map(len,tree.layers)),workloads=result,
               negative_cache_checks=2,distinct_raw_bytes=sum(map(len,rows)))
    (out/'cache-verified.json').write_text(json.dumps(state,indent=2)+'\n')
    return state


if __name__=='__main__':
    cli=argparse.ArgumentParser();cli.add_argument('mode',choices=('install','read'));cli.add_argument('folder',type=Path)
    args=cli.parse_args();r=install(args.folder) if args.mode=='install' else read_local(args.folder)
    print(args.mode,r.get('total_persisted',r.get('local_load_seconds')))
