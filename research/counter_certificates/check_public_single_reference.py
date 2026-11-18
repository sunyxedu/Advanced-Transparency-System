"""Compute paired public-update costs one directory profile at a time on the same guest image."""

import argparse
from base64 import b64decode
from bisect import bisect_left
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import subprocess
from tempfile import TemporaryDirectory

import cbor2

from check_ct_certified_service import policy
from check_public_directory_work import batches,execute,source_journal,wire
from ct_balance_log import Archive,read
from ct_semantic_epoch import Archive as VIndexArchive,CountedSource,read_counted
from ct_semantic_index import SourceIndex
from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path
from single_posting_merkle import Directory as BinaryDirectory, EMPTY, direction, fork_hash, leaf
from check_compact_balance import append_head


def check_binary_shape():
    def root(heads):
        if not heads:
            return EMPTY
        if len(heads) == 1:
            k,h = next(iter(heads.items()))
            return leaf(k,h).digest
        bit = 256-(min(heads)^max(heads)).bit_length()
        left = {k:v for k,v in heads.items() if not direction(k,bit)}
        right = {k:v for k,v in heads.items() if direction(k,bit)}
        return fork_hash(bit,root(left),root(right))
    keys = [0,1,2,4,1<<255,1<<254,3,(1<<255)+1,9,8]
    d, heads = BinaryDirectory(),{}
    for i,key in enumerate(keys+keys[::-1],1):
        old = d.root
        h = append_head(heads.get(key),key,i)
        prior = d.put(key,h)
        assert prior.open(old,key) == heads.get(key)
        heads[key] = h
        assert d.root == root(heads)
        for q in [*keys,7]:
            assert d.open(q).open(d.root,q) == heads.get(q)


def run(a):
    check_binary_shape()
    data = a.corpus.read_bytes()
    subprocess.run([a.verifier,"verify-prefix"],input=data,check=True,capture_output=True)
    corpus = json.loads(data)
    records = [b64decode(v,validate=True) for v in corpus["Texts"]]
    cuts = sorted(set(a.cut))
    assert cuts and cuts[-1] == len(records) and 0 < a.window <= cuts[0]
    assert all(hi-lo >= a.window for lo,hi in zip(cuts,cuts[1:])) and a.warm_block > 0 and a.workers > 0
    wanted = {int((d/"position").read_text()):d for d in a.select}
    assert len(wanted) == len(a.select)
    mapper = sha256(a.wasm.read_bytes()).digest()
    with policy(a.reader,a.wasm,mapper) as project:
        labels = []
        for i in range(0,len(records),256):
            labels.extend(project(records[i:i+256]))
    bits = a.replay_bits or 1
    mode = dict(replay=True) if a.replay_bits else dict(merkle=True)
    label = "reference" if a.official_vindex else f"candidate-{bits}" if a.replay_bits else "merkle"
    model = VIndexArchive(mapper) if a.official_vindex else Archive(bits,mapper,**mode)
    truth, positions = Directory(TreeHash,True),{}
    for i,(raw,keys) in enumerate(zip(records,labels,strict=True)):
        truth.append_leaf(TreeHash.leaf(raw))
        for k in set(keys):
            positions.setdefault(k,[]).append(i)
    results = []
    def measure(i,tape,source,expected,keys,closure):
        with TemporaryDirectory() as td:
            cycles = execute(a.host,a.image,Path(td),int(not a.official_vindex),tape,source,expected)
        return dict(position=i,keys=len(set(keys)),cycles=cycles,witness_bytes=len(tape),root_closure=closure)
    with ThreadPoolExecutor(max_workers=a.workers) as pool:
        queue = deque()
        for i,stop,_,sampled in batches(cuts,a.window,a.warm_block):
            raw,keys = records[i:stop],labels[i:stop]
            source = source_journal(mapper,raw,keys)
            prepared = model.prepare(raw,keys,source)
            tape,before,after = prepared[:3]
            actual = after.raw if a.official_vindex else model.raw.root()
            assert actual == truth.at(stop).root
            if sampled:
                prefix = b"CTSTEP02"+mapper if a.official_vindex else b"BRSTEP01"+mapper+model.code
                expected = prefix+before.encode()+after.encode()
                if i in wanted:
                    example = wanted.pop(i)
                    assert (example/"source.expected").read_bytes() == source
                    (example/(label+".input")).write_bytes(tape)
                    (example/(label+".expected")).write_bytes(expected)
                closure = bool(keys[0]) and model.directory.rows[0,0].header.pending == 0 if a.replay_bits else None
                queue.append(pool.submit(measure,i,tape,source,expected,keys[0],closure))
                if len(queue) >= 4*a.workers:
                    results.append(queue.popleft().result())
        results.extend(f.result() for f in queue)
    assert not wanted
    packets = []
    counted = CountedSource(SourceIndex(records,labels)) if a.official_vindex else None
    test_keys = sorted(positions)[::max(1,len(positions)//9)]+[b"public-prefix.absent."]
    for pin in sorted({0,*cuts,*(end-a.window for end in cuts)}):
        for k in test_keys:
            for lo in (0,pin//2):
                p = positions.get(k,[])
                rows = tuple((i,records[i]) for i in p[bisect_left(p,lo):bisect_left(p,pin)])
                for latest in (False,True):
                    if a.official_vindex:
                        proof = counted.query(k,lo,pin,latest)
                        consistency = consistency_path(truth.at(len(records)),pin)
                        packet = (proof,consistency)
                        answer = read_counted(model.state,pin,truth.at(pin).root,k,lo,pin,latest,proof,consistency)
                    else:
                        packet = model.evidence(pin,k,lo,pin,latest)
                        answer = read(model.state,bits,pin,truth.at(pin).root,k,lo,pin,latest,packet,**mode)
                    assert answer == (rows[-1:] if latest else rows)
                    packets.append(dict(pin=pin,returned=len(answer),latest=latest,
                                        bytes=len(cbor2.dumps(wire(packet),canonical=True))))
    if not a.official_vindex:
        assert all(model.postings[k].positions==v for k,v in positions.items()) and len(model.postings)==len(positions)
    return dict(protocol=label,corpus=sha256(data).hexdigest(),root=truth.root().hex(),cuts=cuts,window=a.window,
                warm_block=a.warm_block,records=len(records),distinct_keys=len(positions),
                measurements=results,packets=packets,cycles_total=sum(r["cycles"] for r in results),
                cycles_median=median(r["cycles"] for r in results),
                empty_median_bytes=median(p["bytes"] for p in packets if not p["returned"]))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for name in ("verifier","corpus","reader","wasm","host","image","output"):
        p.add_argument(name,type=Path)
    p.add_argument("--cut",type=int,nargs="+",required=True)
    p.add_argument("--window",type=int,default=32)
    p.add_argument("--warm-block",type=int,default=256)
    p.add_argument("--workers",type=int,default=4)
    p.add_argument("--select",type=Path,nargs="*",default=[])
    protocols = p.add_mutually_exclusive_group()
    protocols.add_argument("--replay-bits",type=int,choices=range(1,9))
    protocols.add_argument("--official-vindex",action="store_true")
    a=p.parse_args()
    result=run(a)
    a.output.write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps({k:v for k,v in result.items() if k not in ("packets","measurements")}))
