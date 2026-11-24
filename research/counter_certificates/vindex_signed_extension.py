"""Extend the archived Go 49,152 prefix to four stock VIndex source chunks under its original signed note."""

from base64 import b64decode
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
from subprocess import run
from time import sleep

from check_ct_certified_service import policy
from check_shared_window_genesis import config
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode, encode
from packed_digit_runs import require
from rank_page_cover import Directory

AREA=Path('tmp/extended-vindex-pages-2026-11-24')
BASE=49_152
LIMIT=262_144
STEP=16_384
# Three interior heads split a default source chunk and four end one exactly.
CUTS=(BASE,65_536,98_304,131_072,163_840,196_608,229_376,LIMIT)
ORIGINAL=Path('tmp/checkpoint-boundaries-2026-11-19/go49152.json')
GO=Path('tmp/streaming-source-2026-11-19/public-go')


def piece(first):
    return AREA/f'signed-{first}-{first+STEP}.json'


def fetch():
    AREA.mkdir(parents=True,exist_ok=True)
    note=b64decode(json.loads(ORIGINAL.read_bytes())['SignedHead'],validate=True)
    (AREA/'original.note').write_bytes(note)
    def load(first):
        dest=piece(first)
        if not dest.exists():
            part=dest.with_suffix('.part')
            for attempt in range(3):
                with part.open('wb') as stream:
                    got=run([GO,'fetch-interval',str(first),str(STEP)],input=note,stdout=stream,stderr=-1)
                if got.returncode==0:break
                if attempt==2:raise RuntimeError(got.stderr.decode())
                sleep(2**attempt)
            part.replace(dest)
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(load,range(BASE,LIMIT,STEP)))


def signed_corpus():
    raw=Directory(TreeHash,True)
    with ORIGINAL.open('rb') as f: run([GO,'verify-prefix'],stdin=f,check=True)
    original=json.loads(ORIGINAL.read_bytes());signed=b64decode(original['SignedHead'],validate=True)
    require(signed==(AREA/'original.note').read_bytes(),'another external note replaced the earlier authority')
    signed_tree=json.loads(run([config('go')[-1],'verify-head'],input=signed,capture_output=True,check=True).stdout)
    rows=[b64decode(v,validate=True) for v in original['Texts']]
    require(len(rows)==BASE and signed_tree['N']==71_661_705,'unexpected archived Go history')
    for v in rows:raw.append_leaf(TreeHash.leaf(v))
    ends=[];wire=0
    for i in range(BASE,LIMIT,STEP):
        path=piece(i)
        with path.open('rb') as stream: result=json.loads(run([GO,'verify-interval'],stdin=stream,capture_output=True,check=True).stdout)
        data=json.loads(path.read_bytes()); require(data['Base']==i and len(data['Texts'])==STEP and
            b64decode(data['SignedHead'],validate=True)==signed and result['Old']==raw.root().hex(), 'bad chronological extension')
        for v in data['Texts']:
            body=b64decode(v,validate=True);rows.append(body);raw.append_leaf(TreeHash.leaf(body))
        require(raw.root().hex()==result['New'],'inconsistent signed interval/raw stream')
        ends.append(dict(end=i+STEP,root=result['New'],consistency_words=len(data['NewToHead'])))
        wire+=path.stat().st_size
    require(len(rows)==LIMIT,'missing final public interval')
    path=tuple(b64decode(x,validate=True) for x in data['NewToHead'])
    provenance=dict(original_prefix=BASE,original_end_root=raw.at(BASE).root.hex(),extended=LIMIT,signed_size=signed_tree['N'],
                    signed_head_sha256=sha256(signed).hexdigest(),signed_bytes=len(signed),signed_rfc_root=b64decode(signed_tree['Hash']).hex(),
                    extended_root=raw.root().hex(),intervals=ends,extended_raw_bytes=sum(map(len,rows[BASE:])),whole_raw_bytes=sum(map(len,rows)),
                    independent_interval_bundle_json_bytes=wire,final_consistency_words=len(path),portal='https://sum.golang.org/',concurrent_interval_readers=2)
    (AREA/'signed-provenance.json').write_text(json.dumps(provenance,indent=2)+'\n')
    return rows,raw,signed,path,provenance


def positions(rows,raw,*,regenerate=False):
    _,trust,_,wasm,vm,_=config('go');stamp=[raw.root(),trust.policy]
    cache=AREA/'mapped.cbor'
    if cache.exists() and not regenerate:
        saved,events=decode(cache.read_bytes());require(saved==stamp,'cached projection from a different raw prefix or program')
        return events
    events={}
    with policy(vm,wasm,trust.policy) as mapper:
        for first in range(0,len(rows),128):
            batch=rows[first:first+128]; mapped=mapper(batch)
            require(len(batch)==len(mapped),'approved mapper skipped original records')
            for j,group in enumerate(mapped):
                for key in set(group):events.setdefault(key,[]).append(first+j)
    cache.write_bytes(encode([stamp,events]))
    return events


if __name__=='__main__':
    fetch(); rows,raw,_,_,report=signed_corpus();events=positions(rows,raw)
    print('verified source',report['signed_size'],report['extended'],len(events),sum(map(len,events.values())),flush=True)
