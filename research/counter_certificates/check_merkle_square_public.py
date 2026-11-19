"""Exercise the authors' untouched Merkle² core on the normalized records of the same public raw batches."""

import argparse
from base64 import b64decode,b64encode
from bisect import bisect_left
from hashlib import sha256,shake_128
from io import BytesIO
import json
import os
from pathlib import Path
from random import Random
from statistics import median
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

from check_ct_certified_service import policy
from checkpoint_buffer import compact_ref
import checkpoint_manifest as cm
import checkpoint_service as svc
import compact_checkpoint_query as cold
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import nested_postings as hist
from rank_page_cover import Directory


PIN="f6e13efccdd0a535ef5aed516fb8a3e280f5b262"
MODULE = """module github.com/ucbrise/MerkleSquare

go 1.26.0

require golang.org/x/crypto v0.58.0
require golang.org/x/sys v0.49.0 // indirect
"""
SUMS = """golang.org/x/crypto v0.58.0 h1:COkYLr4k7nDI4r6QtMML2AfzeIswWHAJthLS6K/M/54=
golang.org/x/crypto v0.58.0/go.mod h1:Xh+kl5A+M0gMiWDytH2Hhr5Z7WbNCpv/eB/EFgfSk+w=
golang.org/x/sys v0.49.0 h1:XbzkgYJHdqh/8m2Uu0W/dQv8nktxx4BFHp1M0gROTXA=
golang.org/x/sys v0.49.0/go.mod h1:hNLxWAXmnKAxqDtdwIYC4bM9oQPEecfsnNMuSxOs3og=
"""
SHA_REFERENCE = """package crypto
import "crypto/sha256"
func Hash(parts ...[]byte) []byte {
    h := sha256.New()
    for _, p := range parts { h.Write(p) }
    return h.Sum(nil)
}
"""


def build(a, *, sha256_reference=False):
    snapshot=subprocess.check_output(["git","-C",a.upstream,"archive",PIN,"core","lib/crypto"])
    a.output.mkdir(parents=True,exist_ok=True)
    binary=(a.output/("reference-sha256" if sha256_reference else "reference")).resolve()
    harness=Path(__file__).with_name("merkle_square_public_reference.go.in").read_bytes()
    env=dict(os.environ,GOTOOLCHAIN="go1.26.0",GOWORK="off")
    with TemporaryDirectory() as folder:
        tmp=Path(folder)
        with tarfile.open(fileobj=BytesIO(snapshot)) as contents:
            contents.extractall(tmp,filter="data")
        if sha256_reference:
            (tmp/"lib/crypto/crypto.go").write_text(SHA_REFERENCE)
        (tmp/"go.mod").write_text(MODULE)
        (tmp/"go.sum").write_text(SUMS)
        (tmp/"main.go").write_bytes(harness)
        subprocess.run([a.go,"build","-mod=readonly","-trimpath","-buildvcs=false","-o",binary,"."],cwd=tmp,env=env,check=True)
        version=subprocess.check_output([a.go,"version"],cwd=tmp,env=env,text=True).strip()
    return binary,sha256(harness).hexdigest(),version


def carry_work(sample, entries, by_key):
    """Rebuild the nested actual prefix and chronological digests using the author's path fields."""
    digest=lambda *parts:shake_128(b"".join(parts)).digest(32)
    decode=lambda value:b64decode(value or "",validate=True)
    n=sample["Size"]
    key=entries[n-1][0]
    name=key.to_bytes(32,"big")
    bits=bytes((byte >> j)&1 for byte in digest(name) for j in reversed(range(8)))
    def content(i):
        assert entries[i][0]==key
        return digest(name,compact_ref(entries[i][1].ref),i.to_bytes(4,"little"))
    chronological=digest(bits,content(n-1))
    proof=sample["Proof"]
    siblings=proof["Siblings"] or []
    paths=proof["PrefixProofs"] or []
    assert len(paths)==len(siblings)==(n & -n).bit_length()-1
    leaves,branches,binary=set(),set(),set()
    calls=0
    for height,(sibling,path) in enumerate(zip(siblings,paths),1):
        locations=by_key[key]
        part=locations[bisect_left(locations,n-(1 << height)):bisect_left(locations,n)]
        edge=decode(path["LeafPartialPrefix"])
        value=edge+b"".join(content(i)+i.to_bytes(4,"little") for i in part)
        leaves.add(value)
        root=digest(value)
        suffix=edge
        for ancestor in path["CopathNodes"]:
            other=decode(ancestor["OtherChildHash"])
            prefix=decode(ancestor["PartialPrefix"])
            message=prefix+(root+other if edge[0]==0 else other+root)
            calls+=1
            branches.add(message)
            if other:
                binary.add(message)
            root=digest(message)
            suffix=prefix+suffix
            edge=prefix
        assert suffix==bits
        chronological=digest(decode(sibling["Hash"]),chronological,root)
    assert chronological==decode(sample["Root"])
    return dict(size=n,carry_height=len(paths),visited_prefix_branches=calls,distinct_prefix_branches=len(branches),
                distinct_two_child_inputs=len(binary),distinct_value_list_inputs=len(leaves))


def check(a):
    binary,harness,version=build(a)
    data=a.corpus.read_bytes()
    verify=[sys.executable,a.verifier,"verify-prefix","--log",a.ct_log] if a.ct else [a.verifier,"verify-prefix"]
    subprocess.run(verify,input=data,check=True,capture_output=True)
    raw=[b64decode(s,validate=True) for s in json.loads(data)["Texts"]]
    end=a.stop or len(raw)
    assert 0<=a.start<end<=len(raw) and a.start%16==end%16==0
    mapper=sha256(a.wasm.read_bytes()).digest()
    labels=[]
    with policy(a.reader,a.wasm,mapper) as project:
        for i in range(0,end,256):
            labels.extend(project(raw[i:min(end,i+256)]))
    tree=Directory(TreeHash,True)
    for value in raw:
        tree.append_leaf(TreeHash.leaf(value))
    archive=svc.Archive(5,mapper,Random(0x4e504c47),raw_view=(tree,raw))
    raw_positions,normalized,by_key,batches,names={},{},{},[],{}
    for i in range(0,end,16):
        m,nodes=cm.make(mapper,i,raw[i:i+16],labels[i:i+16])
        archive.ingest(m,nodes,m.statement())
        entries=[]
        for k,n in nodes:
            pos=len(normalized)
            normalized[pos]=n
            by_key.setdefault(k,[]).append(pos)
            entries.append(dict(Key=b64encode(k.to_bytes(32,"big")).decode(),Value=b64encode(compact_ref(n.ref)).decode()))
        batches.append(dict(End=i+16,Entries=entries))
        for j,items in enumerate(labels[i:i+16],i):
            for name in set(items):
                k=route(name)
                assert names.setdefault(k,name)==name
                raw_positions.setdefault(k,[]).append(j)
    miss=route(b"checkpoint-work.absent.")
    assert miss not in raw_positions
    names[miss]=b"checkpoint-work.absent."
    before=sorted(k for k,pos in raw_positions.items() if pos[0]<max(1,a.start))
    if not before:
        before=sorted(raw_positions)
    probes = sorted({miss,max(before,key=lambda k:bisect_left(raw_positions[k],a.start)),
                     *before[::max(1,len(before)//4)]})
    offsets={0,1,2,7,31,67,127,191,255,(end-a.start)//16}
    questions, expected=[],[]
    for hi in sorted({a.start+16*j for j in offsets if 0<a.start+16*j<=end}):
        for k in probes:
            for kind,lo in (("latest",0),("complete",0),("complete",16*((hi//2)//16))):
                if lo>=hi:
                    continue
                poss=[pos for pos in by_key.get(k,()) if lo <= normalized[pos].ref.last < hi]
                if kind=="latest":
                    poss=poss[-1:]
                questions.append(dict(Low=lo,High=hi,Key=b64encode(k.to_bytes(32,"big")).decode(),Kind=kind))
                expected.append((k,poss))
    anchors=[1 << h for h in range(len(normalized).bit_length())] if a.carries else []
    source=dict(Start=a.start,Batches=batches,Probes=questions,Rounds=a.rounds,Carries=anchors)
    encoded=json.dumps(source,separators=(",",":")).encode()
    env=dict(os.environ,GOMAXPROCS="1")
    proc=subprocess.run([binary],input=encoded,capture_output=True,env=env)
    if proc.returncode:
        raise RuntimeError(proc.stderr.decode()[-2200:])
    report=json.loads(proc.stdout)
    assert report["Entries"]==len(normalized)
    entries={p:(k,normalized[p]) for k,positions in by_key.items() for p in positions} if anchors else {}
    carries=[carry_work(sample,entries,by_key) for sample in report["Carries"]]
    assert [c["size"] for c in carries]==anchors
    stats={}
    for q,(k,poss),result in zip(questions,expected,report["Queries"],strict=True):
        assert (result["Positions"] or [])==poss and result["Kind"]==q["Kind"]
        lo,hi=q["Low"],q["High"]
        items=[normalized[i] for i in poss]
        last=q["Kind"]=="latest"
        proof=hist.prove(items,lo,hi,last)
        got=hist.read(tuple(n.ref for n in items),lo,hi,last,proof)
        truth=raw_positions.get(k,())
        truth=truth[bisect_left(truth,lo):bisect_left(truth,hi)]
        target=tuple((p,TreeHash.leaf(raw[p])) for p in (truth[-1:] if last else truth))
        assert got==target
        packet=cold.encode(archive,hi,names[k],lo,hi,last)
        opened=cold.read(archive.p,5,archive.state,hi,tree.at(hi).root,names[k],lo,hi,last,packet)
        assert opened==tuple((i,raw[i]) for i,_ in target)
        result["Route"]=k.to_bytes(32,"big").hex()
        result["OriginalPayloadBytes"]=sum(len(row) for _,row in opened)
        result["OriginalOutputs"]=len(opened)
        result["CandidatePacket"]=len(packet)
        category="absent-id" if k==miss else "empty-interval" if not poss else q["Kind"]
        group=stats.setdefault(category,[])
        group.append(result)
    outcome=dict(corpus=sha256(data).hexdigest(),harness=harness,binary=sha256(binary.read_bytes()).hexdigest(),
                 upstream=PIN,go=version,records=end,from_raw=a.start,block=16,normalized=len(normalized),probes=len(expected),
                 normalized_workload=sha256(encoded).hexdigest(),append_ns=report["AppendNS"],
                 native_heap_delta=report["LiveHeapDelta"],authors_estimated_tree_bytes=report["EstimatedTreeBytes"],
                 categories={k:{field:median(q[field] for q in v) for field in ("ProofFields","ProofJSON","DigestFields",
                             "ExtensionFields","GenerateNS","VerifyNS","CandidatePacket","OriginalPayloadBytes")} for k,v in stats.items()},
                 queries=report["Queries"],carries=carries)
    (a.output/"reference.json").write_text(json.dumps(outcome,separators=(",",":"))+"\n")
    print(json.dumps({k:outcome[k] for k in ("records","normalized","append_ns","native_heap_delta","categories")}))


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for name in ("verifier","corpus","reader","wasm","upstream","go","output"):
        p.add_argument(name,type=Path)
    p.add_argument("--ct",action="store_true")
    p.add_argument("--ct-log",choices=("argon","sabre"),default="argon")
    p.add_argument("--start",required=True,type=int)
    p.add_argument("--stop",type=int)
    p.add_argument("--rounds",default=5,type=int)
    p.add_argument("--carries",action="store_true")
    check(p.parse_args())
