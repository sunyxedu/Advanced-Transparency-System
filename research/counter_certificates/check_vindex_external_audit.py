"""Compare an independently sorted all-history VIndex archive with upstream disk-backed publication on signed Go and CT."""

import argparse
from base64 import b64encode,b64decode
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import pack,unpack
from subprocess import run
from tempfile import TemporaryDirectory
from time import perf_counter

from check_ct_certified_service import policy
from check_four_slot_workloads import SAMPLES
from check_named_prefix_patricia import CASES,calendar,inputs
from check_shared_window_genesis import config
from ct_cold_disclosure import TreeHash,visit
import external_prefix_caps as caps
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path,inclusion_path,verify_consistency,verify_inclusion
from shared_window_genesis_head import public_roots,pack_head
from vindex_external_audit import EMPTY,ExternalAudit,SourceValues,externally_sort,verify_lookup
from vindex_history import verify_positions,verify_at_checkpoint
from types import SimpleNamespace
import zstandard


AREA=Path('tmp/trillian-external-audit-2026-11-23')
REV='bea9f0219d7990674cb659a213d26a5347585e53'


def prepare(case,width):
    n=SAMPLES[case];area=AREA/(case+str(n));area.mkdir(exist_ok=True,parents=True);dates=calendar(case,n,width)
    corpus=CASES/(case+str(n)+'.json');sig=json.loads(corpus.read_bytes());sig.pop('Texts')
    rows,labels,_,sample,trust,_=inputs(case,n)
    (area/'signed').write_text(json.dumps(sig));(area/'calendar').write_text(json.dumps(dates))
    positions=defaultdict(list)
    for p,keys in enumerate(labels):
        for name in set(keys):positions[name].append(p)
    names=sorted(positions);popular=max(names,key=lambda k:(len(positions[k]),k));rng=Random(n+103);last=0
    with (area/'oracle.input').open('w') as stream,(area/'raw.frames').open('wb') as tape,(area/'expected').open('w') as check:
        for e,end in enumerate([0,*dates]):
            recent=sorted({k for group in labels[last:end] for k in group})
            touched=rng.choice(recent) if recent else popular
            targets=(popular,touched,rng.choice(names),touched+b'~unregistered' if len(touched)<1000 else b'~external-unknown')
            json.dump(dict(Rows=[b64encode(row).decode() for row in rows[last:end]],Queries=[k.decode() for k in targets]),stream)
            stream.write('\n');answers=[]
            for j,k in enumerate(targets):
                high=max(0,end-1) if j==2 else end;low=max(0,high-32);latest=j%2==0
                if e==len(dates) and j==0:low=0;latest=False
                hits=[p for p in positions.get(k,()) if low<=p<high];hits=hits[-1:] if latest else hits
                # Authenticate the raw-retrieval side to independently held original endpoints.
                raw=sample.tree.at(high);here=sample.tree.at(end)
                verify_consistency(high,end,raw.root,here.root,consistency_path(here,high))
                for p in hits:verify_inclusion(high,p,TreeHash.leaf(rows[p]),raw.root,inclusion_path(raw,p))
                answers.append(dict(key=k.decode(),lo=low,hi=high,last=latest,hits=hits,raw_pin=raw.root.hex(),
                    bodies=sha256(caps.encode([(p,rows[p]) for p in hits])).hexdigest()))
            json.dump(dict(raw=sample.tree.at(end).root.hex(),questions=answers),check);check.write('\n')
            for row in rows[last:end]:tape.write(pack('>I',len(row))+row)
            last=end
    print(case,n,'signed input and independent window goldens',sample.signed_size,len(dates),flush=True)


def offline(case):
    n=SAMPLES[case];area=AREA/(case+str(n));dates=json.loads((area/'calendar').read_text())
    _,trust,_,wasm,vm,notes=config('go' if case=='go' else 'sabre');require(sha256(wasm.read_bytes()).digest()==trust.policy,'unapproved mapper')
    sig=json.loads((area/'signed').read_text());origin='sum.golang.org' if case=='go' else case
    head=b64decode(sig['SignedHead']) if case=='go' else sig['SignedHead']
    signed_size,fixed=public_roots(origin,pack_head(origin,head),notes)
    raw=SourceValues(area);count=0
    def events():
        nonlocal count
        with (area/'raw.frames').open('rb') as f,(area/'raw.roots').open('w') as roots,policy(vm,wasm,trust.policy) as mapper:
            roots.write(EMPTY.hex()+'\n')
            for e,end in enumerate(dates,1):
                while count<end:
                    size=min(64,end-count);batch=[];offsets=[]
                    for _ in range(size):
                        offsets.append(f.tell());prefix=f.read(4);require(len(prefix)==4,'truncated original source');length=unpack('>I',prefix)[0]
                        row=f.read(length);require(len(row)==length,'missing original raw record');batch.append(row)
                    keys=mapper(batch);require(len(keys)==len(batch),'mapper row extent changed')
                    for off,record,ks in zip(offsets,batch,keys,strict=True):
                        raw.append(off,TreeHash.leaf(record))
                        for k in set(ks):yield e,count,k
                        count+=1
                roots.write(raw.root().hex()+'\n')
            require(not f.read(1) and count==n,'incorrect signed input end')
        signed=fixed[signed_size]
        verify_consistency(n,signed_size,raw.root(),signed,tuple(map(b64decode,sig['ToHead'])))
        if len(fixed)>1:
            prior=next(v for v in fixed if v!=signed_size);verify_consistency(n,prior,raw.root(),fixed[prior],tuple(map(b64decode,sig['ToPinned'])))
            verify_consistency(prior,signed_size,fixed[prior],signed,tuple(map(b64decode,sig['AfterPinned'])))
    before=perf_counter();it,stats=externally_sort(events(),area,'64K');raw.close();ordered=perf_counter()
    db=ExternalAudit(area/'dated',block_rows=64);db.build(it,len(dates));db.close()
    files={f.name:f.stat().st_size for f in (area/'dated').iterdir() if f.is_file()}
    result=dict(**stats,**db.stats,recorded_files=files,ingest_plus_private_sort_seconds=ordered-before,
        native_temporal_build_seconds=perf_counter()-ordered,source_signature_extent=signed_size,original_rows=count)
    (area/'offline.json').write_text(json.dumps(result,indent=2)+'\n');print(case,result,flush=True)


def oracle(case):
    n=SAMPLES[case];area=AREA/(case+str(n));_,_,_,wasm,_,_=config('go' if case=='go' else 'sabre')
    sha=run(['git','-C',str(AREA/'incubator'),'rev-parse','HEAD'],capture_output=True,text=True,check=True).stdout.strip()
    require(sha==REV,'unapproved upstream code version')
    with TemporaryDirectory(dir=area) as work,(area/'oracle.input').open('rb') as incoming,(area/'upstream.jsonl').open('wb') as output:
        start=perf_counter()
        with (area/'upstream.log').open('wb') as err:
            run([str(AREA/'upstream-audit'),str(wasm),work],stdin=incoming,stdout=output,stderr=err,check=True)
        stats=dict(upstream=sha,elapsed=perf_counter()-start,current_db_bytes=sum(p.stat().st_size for p in Path(work).rglob('*') if p.is_file()))
    (area/'oracle.json').write_text(json.dumps(stats,indent=2)+'\n');print(case,stats,flush=True)


def compare(case):
    n=SAMPLES[case];area=AREA/(case+str(n));db=ExternalAudit(area/'dated',existing=True);counts=positives=missing=returned=words=0
    path_bytes=0;true_roots=sha256();occurrences=0;rawdb=SourceValues(area,existing=True);transport=0;bytes_returned=0
    zipc=zstandard.ZstdCompressor(level=9)
    with (area/'upstream.jsonl').open() as upstream,(area/'expected').open() as truth,(area/'raw.roots').open() as raws:
        for e,(line,reference,r) in enumerate(zip(upstream,truth,raws,strict=True)):
            original=json.loads(line);gold=json.loads(reference);root=db.root(e)[1]
            require(original['Map']==root.hex() and r.strip()==gold['raw']==original['Raw'],'incorrect native MPT or signed raw root')
            true_roots.update(root);end=original['End'];occurrences+=original['Occurrences']
            cut=SimpleNamespace(n=end,subroot=rawdb.subroot)
            for wire,q in zip(original['Queries'],gold['questions'],strict=True):
                key=q['key'].encode();v,proof,data=db.lookup(e,key)
                require(wire['Key']==q['key'] and wire['Found']==(v is not None) and wire['Value']==(v or bytes(32)).hex() and
                        b64decode(wire['Proof'] or '')==proof,'different original output-log MPT membership or absence wire')
                verify_lookup(root,key,v,proof)
                opening=db.window(data,q['lo'],q['hi'],q['last'])
                actual=verify_positions(v,0,end,q['lo'],q['hi'],q['last'],opening)
                require(list(actual)==q['hits'],'different actual raw positions')
                pin=q['hi'];cp=consistency_path(cut,pin);records=tuple(rawdb.rows(p) for p in actual);siblings=[]
                spans=[(p,p+1) for p in actual]
                if spans:visit(pin,spans,lambda s,w:siblings.append(rawdb.subroot(s,w)),lambda p:None,lambda a,b:None)
                output=verify_at_checkpoint(v,0,end,bytes.fromhex(gold['raw']),pin,bytes.fromhex(q['raw_pin']),
                    q['lo'],q['hi'],q['last'],opening,tuple(cp),records,tuple(siblings))
                require(sha256(caps.encode(output)).hexdigest()==q['bodies'],'corrupted complete returned raw bodies')
                op=[opening.before,opening.hits,opening.after,opening.hidden,opening.ops] if opening else None
                transport+=3+len(zipc.compress(caps.encode([v,proof,op,records,siblings,cp])))
                bytes_returned+=sum(map(len,records));counts+=1;positives+=bool(v is not None);missing+=v is None;returned+=len(actual)
                if opening:words+=len(opening.hidden)
                path_bytes+=len(proof)
    require(occurrences==json.loads((area/'offline.json').read_text())['value_leaves'],'upstream and mapped occurrence counts differ')
    db.close();rawdb.close();out=dict(complete_individual_zstd9_bytes=transport,bytes_returned=bytes_returned,requests=counts,present=positives,absent=missing,returned=returned,mpt_proof_bytes=path_bytes,
        equal_native_roots=e+1,roots_sha256=true_roots.hexdigest(),sorted_window_siblings=words,matched_upstream=REV)
    (area/'verified.json').write_text(json.dumps(out,indent=2)+'\n');print(case,out,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=tuple(SAMPLES));p.add_argument('task',choices=('prepare','offline','oracle','compare'))
    a=p.parse_args()
    if a.task=='prepare':prepare(a.case,0 if a.case=='go' else 32)
    else:{'offline':offline,'oracle':oracle,'compare':compare}[a.task](a.case)
