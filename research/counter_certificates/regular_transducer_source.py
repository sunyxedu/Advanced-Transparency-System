"""Canonical signed raw source for a bounded deterministic byte transducer, tied to its exact WASM bytes."""

import argparse
from base64 import b64decode
from hashlib import sha256
import json
import os
from pathlib import Path
from random import Random
import struct
import subprocess
from tempfile import TemporaryDirectory

from check_ct_certified_service import policy
from check_shared_window_genesis import config
from check_signed_projection import load
import checkpoint_manifest as manifest
from ct_cold_disclosure import TreeHash
from detached_graph_read import Trust
import external_prefix_caps as caps
from fork_checkpoint import append,EMPTY_CHAIN
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path
import shared_manifest_source as normalized
from vindex_history import digest


HERE=Path(__file__).with_name('ct_semantic_vm')/'step/src/bin/regular_source'
TC=Path('tmp/ct-semantic-vm-2026-11-18')
HOST=TC/'target/release/ct-semantic-host'


def leb(n):
    s=bytearray()
    while n>=128:s.append(128|(n&127));n>>=7
    s.append(n);return bytes(s)


def template():
    with TemporaryDirectory() as tmp:
        target=Path(tmp)/'fixed.wasm'
        subprocess.run(['wat2wasm',HERE/'template.wat','-o',target],check=True)
        value=target.read_bytes()
    encoded=(HERE/'template_bytes.rs').read_text().strip()
    require(encoded.startswith('&[') and encoded.endswith(']'),'wrong verifier-side template')
    expected=bytes(int(x.strip(),16) for x in encoded[2:-1].split(',') if x.strip())
    require(expected==value,'WABT source does not reproduce the public guest template')
    return value


def module(accept,table):
    n=len(accept)
    require(1<=n<=64 and set(accept)<={0,1} and len(table)==512*n
            and all(s<n and op<=2 for s,op in zip(table[::2],table[1::2],strict=True)),'invalid original finite transducer')
    body=b'\x02'+b'\x00\x41\x80\x02\x0b'+leb(n)+accept+b'\x00\x41\x80\x20\x0b'+leb(len(table))+table
    return template()+b'\x0b'+leb(len(body))+body


def token_policy():
    accept=bytes((0,1,1,0));rules=bytearray()
    for state in range(4):
        for b in range(256):
            if state>=2:next_state,action=state,0
            elif 33<=b<=126:next_state,action=1,1
            elif state==1 and b in b' \t\r\n':next_state,action=2,0
            else:next_state,action=3,0
            rules.extend((next_state,action))
    return accept,bytes(rules)


def project(raw,accept,rules):
    state=0;value=bytearray()
    for b in raw:
        i=2*(state*256+b);state,op=rules[i:i+2]
        if op:
            if len(value)>=1024 or not 33<=b<=126:return ()
            value.append(b+32 if op==2 and 65<=b<=90 else b)
    return (bytes(value),) if accept[state] and value else ()


def build(out,limit=256):
    require(128<limit<=49152,'expected actual original cut beyond 128')
    store,trust,_,_,reader,go=config('go'); signed=load(store,'signed-head')
    corpus=Path('tmp/checkpoint-boundaries-2026-11-19/go49152.json').read_bytes()
    subprocess.run([go,'verify-prefix'],input=corpus,capture_output=True,check=True)
    rows=[b64decode(x,validate=True) for x in json.loads(corpus)['Texts']]
    tree=Directory(TreeHash,True)
    for x in rows:tree.append_leaf(TreeHash.leaf(x))
    ends=(16,20,128,limit);accept,rules=token_policy();wasm=module(accept,rules);policy_id=sha256(wasm).digest()
    (out/'policy.wasm').write_bytes(wasm);subprocess.run(['wasm-validate',out/'policy.wasm'],check=True)
    chunks=[];labels=[]
    with policy(reader,out/'policy.wasm',policy_id) as wasm_project:
        for a,b in zip((0,*ends),ends):labels.extend(wasm_project(rows[a:b]))
    require(labels==[project(v,accept,rules) for v in rows[:limit]],'original WASM does not match the native transducer')
    chain=EMPTY_CHAIN;frames=[]
    for a,b in zip((0,*ends),ends):
        m,_=manifest.make(policy_id,a,rows[a:b],labels[a:b]);frames.append(m);chain=append(chain,m.statement())
        chunks.append(manifest.raw_input(a,rows[a:b]))
    private=b'RGtrace1'+bytes((len(accept),))+accept+rules+struct.pack('<I',len(ends))+b''.join(struct.pack('<I',len(x))+x for x in chunks)
    expected=b'CPCARRY1'+policy_id+struct.pack('>QI',limit,len(ends))+chain
    (out/'source.input').write_bytes(private);(out/'expected').write_bytes(expected)
    (out/'regular-frames').write_bytes(caps.encode(chunks));(out/'regular-journals').write_bytes(caps.encode([m.statement() for m in frames]))
    signed[3]=consistency_path(tree.at(signed[1]),limit)
    transfer=caps.encode([signed,normalized.encode(frames)])
    (out/'source-bridge').write_bytes(transfer)
    (out/'regular-raw').write_bytes(caps.encode(rows[:limit]));(out/'regular-labels').write_bytes(caps.encode(labels))
    original_labels=(Path('tmp/go-scaled-direct-2026-11-22')/'native-labels.cbor').read_bytes()
    old=caps.decode(original_labels)
    info=dict(raw_cut=limit,external_signed_size=71661705,public_calendar=ends,raw_root=tree.at(limit).root.hex(),registered_wasm=policy_id.hex(),
              wasm_size=len(wasm),source_table_bytes=len(rules)+len(accept),actual_variable_keys=len({k for row in labels for k in row}),
              emitted=sum(map(len,labels)),same_as_original_Go_policy=sum(list(labels[i])==old[i] for i in range(limit)),
              compared_original_WASM_rows=len(labels),predicate='first nonempty leading printable token with ASCII whitespace termination',
              original_go_policy=trust.policy.hex(),source_bridge_bytes=len(transfer))
    (out/'regular-source.json').write_text(json.dumps(info,indent=2)+'\n');return info


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('out',type=Path);p.add_argument('--limit',type=int,default=256);args=p.parse_args();args.out.mkdir(parents=True,exist_ok=True);print(build(args.out,args.limit))
