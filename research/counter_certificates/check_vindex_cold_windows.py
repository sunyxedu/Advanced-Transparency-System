"""Verify complete seven-query packets in a receiver without the source or any old map cache."""

import argparse
from collections import defaultdict
from copy import deepcopy
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
from subprocess import run
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import zstandard
from check_named_prefix_patricia import inputs
from check_shared_window_genesis import config
from check_vindex_external_audit import AREA as ORIGINAL
from check_vindex_numeric_windows import AREA, CASES, build, emit, select
from external_prefix_caps import encode, decode
from packed_digit_runs import require
from vindex_cold_public import build as build_deployed,compact,get_snapshot
from vindex_cold_windows import authenticate_raw, decode_cold, elementary, indexed_evidence, native_parts, raw_frontier, raw_signature
from vindex_numeric_windows import Window


COLD=AREA/'cold'
DEPLOY=AREA/'deployment'
HERE=Path(__file__).resolve()


def brotli(raw,expand=False):
    js="const z=require('node:zlib'),f=require('node:fs'),d=f.readFileSync(0);f.writeFileSync(1,"+(
        "z.brotliDecompressSync(d,{maxOutputLength:134217728})" if expand else
        "z.brotliCompressSync(d,{params:{[z.constants.BROTLI_PARAM_QUALITY]:11}})")+ ")"
    return run(['node','-e',js],input=raw,capture_output=True,check=True).stdout


def methods(raw,high):
    variants=[b'N'+raw,b'Z'+zstandard.ZstdCompressor(level=9).compress(raw)]
    if high:
        variants.extend([b'Z'+zstandard.ZstdCompressor(level=19).compress(raw),b'B'+brotli(raw)])
    return min(variants,key=len)


def expand(frame):
    t,p=frame[:1],frame[1:]
    if t==b'N':return p
    if t==b'Z':return zstandard.ZstdDecompressor().decompress(p,max_output_size=1<<27)
    require(t==b'B','unknown cold compression')
    return brotli(p,True)


def unpack(blob):
    if blob[:1]==b'C':return decode(expand(blob[1:]))
    require(blob[:1]==b'S','invalid cold envelope')
    a,b=decode(blob[1:]); mode,evidence=decode(expand(a)); orig,payload,proof=decode(expand(b))
    return [mode,orig,evidence,payload,proof]


def digests(outputs):
    return [[len(row),sum(len(body) for _,body in row),sha256(encode(row)).hexdigest()] for row in outputs]


def isolated(case,blob,folder,arguments):
    with TemporaryDirectory() as td:
        child=run([sys.executable,HERE,'--read',str(arguments.resolve())],input=blob,cwd=td,capture_output=True)
        if child.returncode:
            raise ValueError(child.stderr.decode()[-900:])
        return json.loads(child.stdout)


def child(path):
    t=json.loads(Path(path).read_text()); windows=[Window(*row) for row in t['requests']]
    cfg=[None,SimpleNamespace(policy=bytes.fromhex(t['policy'])),None,t['wasm'],t['vm'],t['go']]
    verified,_=decode_cold(unpack(sys.stdin.buffer.read()),t['case'],windows,t['dates'],cfg,t['binary'],t['trust'],t['legacy'])
    print(json.dumps(digests(verified)))


def artifact(case,native,legacy,redo=False):
    d=COLD/case;d.mkdir(exist_ok=True,parents=True); dates=CASES[case];end=dates[-1]
    if redo or not (d/'capture.json').is_file():
        os.environ['VINDEX_COLD_CAPTURE']=str(d)
        try:emit(case,native)
        finally:os.environ.pop('VINDEX_COLD_CAPTURE')
    saved=json.loads((d/'capture.json').read_bytes()); stock=json.loads((AREA/case/'responses.json').read_bytes());held,trace=native_parts(stock)
    require(tuple(held)==dates,'different native archives')
    rows,labels,_,sample,_,_=inputs(case,end)
    posts=defaultdict(list)
    for i,keys in enumerate(labels):
        for k in set(keys):posts[k.decode('ascii')].append(i)
    requests,keys=select(posts,dates);bands=elementary(requests,dates)
    truth=[[(p,rows[p]) for p in posts.get(w.key,[]) if w.lo<=p<w.hi] for w in requests]
    golden=digests(truth);positions=sorted({p for row in truth for p,_ in row});payload=[rows[p] for p in positions]
    stops={w.hi for w in requests};raw=sample.tree.at(end)
    sig=raw_signature(case,json.loads((ORIGINAL/(case+str(end))/'signed').read_bytes()))
    pinned=config(case);authenticate_raw(case,end,raw.root,sig,pinned[-1])
    args=dict(case=case,dates=dates,requests=[[w.key,w.lo,w.hi] for w in requests],policy=pinned[1].policy.hex(),
              wasm=str(pinned[3].resolve()),vm=str(pinned[4].resolve()),go=str(pinned[5].resolve()),binary=str(native.resolve()),
              trust=str((d/'trust.json').resolve()),legacy=str(legacy.resolve()))
    (d/'queries.json').write_text(json.dumps(args))
    rawsets={}
    for old in (False,True):
        hidden=[]
        def supplied(a,n):
            word=raw.subroot(a,n);hidden.append(word);return word
        recovered=raw_frontier(end,stops|({dates[0]} if old else set()),positions,payload,supplied)
        require(all(h==sample.tree.at(k).root for k,h in recovered.items()),'unexpected requested original head')
        rawsets[old]=[sig,payload,hidden]
    rawsets['full']=[sig,list(rows),[]]
    rawsets['public']=rawsets[False]
    variants={}
    def make(label,mode,ev,route,choices=None):
        variants[label]=(mode,ev,route,choices)
    # The price of compressed whole packets can depend on layout. Price all
    # two-frontier assignments and retain an explicit all-late/earliest arm.
    keyset=sorted({b.key for b in bands}); plans=set()
    for bits in product((0,1),repeat=len(keyset)):
        preference=dict(zip(keyset,bits,strict=True))
        plans.add(tuple(preference[b.key] if b.hi<=dates[0] else 1 for b in bands))
    all_late=(1,)*len(bands)
    oldest=tuple(int(b.hi>dates[0]) for b in bands)
    for choices in sorted(plans):
        ev=indexed_evidence(saved,trace,bands,choices,dates)
        make(''.join(map(str,choices)),'stock',ev,0 in choices,choices)
    live={}
    if case=='go':
        public,info=get_snapshot(DEPLOY/'cohort-a',keys,end,raw.root,legacy)
        for k,ps in info['Positions'].items():require(ps==[p for p in posts.get(k,[]) if p<end], 'different production mapper for the requested original key')
        ev=compact(public,info,raw.root);make('gopherwatch','gopherwatch-v0.1.0',ev,'public')
        live=dict(actual_input=info['Input'],actual_output=info['Output'],operator_signed_input_root=info['InputRoot'],operator_signed_output_root=info['OutputRoot'],
                  genuine_lookup_json_bytes=sum((DEPLOY/'cohort-a'/sha256(k.encode()).hexdigest()).stat().st_size for k in keys),
                  authentic_posting_per_key={k:len(p['index_value'] or []) for k,p in public.items()})
    make('replay','full-replay',None,'full')
    # Independently compress proof/plan and the common body+external-proof
    # stream once. Also test a single whole-file stream on every finalist.
    rawframes={}
    for mode in (False,True,'full'):
        rawframes[mode]=methods(encode(rawsets[mode]),True)
    rawframes['public']=rawframes[False]
    costs={}
    for label,(mode,ev,route,choices) in variants.items():
        idx=methods(encode([mode,ev]),True)
        blob=b'S'+encode([idx,rawframes[route]])
        costs[label]={'split':len(blob),'index_frame':len(idx),'raw_frame':len(rawframes[route]),'tag':blob[:1].decode()}
    left=''.join(map(str,all_late));early=''.join(map(str,oldest));ranked=sorted((k for k in costs if k[0] in '01'),key=lambda k:costs[k]['split'])
    finalists=list(dict.fromkeys([left,early,*ranked[:3],'replay']+(['gopherwatch'] if live else [])))
    wires={};tests=0
    for label in finalists:
        mode,ev,route,_=variants[label];sg,rs,ws=rawsets[route];packet=[mode,sg,ev,rs,ws]
        canonical=encode(packet);whole=b'C'+methods(canonical,True)
        idx=methods(encode([mode,ev]),True);split=b'S'+encode([idx,rawframes[route]])
        wire=min((whole,split),key=len); got=isolated(case,wire,d,d/'queries.json');require(got==golden,'detached cold reader returned another original window')
        costs[label].update(whole=len(whole),cold=len(wire),uncompressed=len(canonical),
                            exact_selected_heads=(2 if mode=='stock' and route else 1 if mode=='stock' else None),
                            paid_output_state_bytes=(sum(len(v) for v in ev[2] if v is not None) if mode=='stock' else None),
                            output_checkpoint_bytes=sum(map(len,ev[1])) if mode=='stock' else None,hidden_output_sibling=len(ev[3]) if mode=='stock' else None,
                            source_signature_and_consistency_cbor=len(encode(sg)),raw_multiproof_words=len(ws),raw_unique=len(rs),
                            payload_body_bytes=sum(map(len,rs)))
        (d/(label+'.packet')).write_bytes(wire);wires[label]=wire;tests+=1
    winner=min((k for k in finalists if k[0] in '01'),key=lambda k:costs[k]['cold']); corrupted=deepcopy(unpack(wires[winner]));corrupted[4][0]=bytes(32)
    invalid=0
    for kind in ('raw','output','scope'):
        bad=deepcopy(corrupted if kind=='raw' else unpack(wires[winner]))
        if kind=='output':bad[2][1][1]=bad[2][1][1][:-8]
        if kind=='scope':bad[2][2][1]=bad[2][2][1][:-1]+b'?'
        try:isolated(case,b'C'+b'N'+encode(bad),d,d/'queries.json')
        except ValueError:invalid+=1
        else:raise ValueError('tampered native/full original cold packet passed')
    report=dict(case=case,original_signed_size=sample.signed_size,windows=len(requests),elementary=len(bands),scope_key='experimentally registered semantic replay witness (v1)',
                original_output=golden,original_returned=sum(len(p) for p in truth),unique_raw=len(positions),unique_raw_bytes=sum(map(len,payload)),
                old_native_snapshot_bytes=saved['OldSnapshotBytes'],old_snapshot_allocated=saved['OldDiskBlocks'],
                old_mpt_genuine_sections_saved_for_known_keys=saved['QueryArchiveBytes'],reopened_queried_keys=saved['ReopenedPackets'],old_pages_reissued=saved['ReissuedOldPages'],
                registered_trust_json_bytes=(d/'trust.json').stat().st_size,verified_finalists=tests,rejected_corruptions=invalid,deployed=live,
                best=winner,all_late=left,oldest=early,frontiers=len(plans),prices=costs)
    (d/'final.json').write_text(json.dumps(report,indent=2)+'\n')
    print(case,'late',costs[left]['cold'],'dual',costs[winner]['cold'],'replay',costs['replay']['cold'],('deployed',costs['gopherwatch']['cold']) if live else '',flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--read');p.add_argument('--refresh',action='store_true');p.add_argument('cases',nargs='*',default=['go','sabre']);a=p.parse_args()
    if a.read:child(a.read)
    else:
        n=build();l=build_deployed(DEPLOY)
        for case in a.cases:artifact(case,n,l,a.refresh)
