"""Price public raw blocks on one guest with identical source assumptions and two binary controls."""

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
import sys
from tempfile import TemporaryDirectory

import cbor2

from check_ct_certified_service import policy
from check_public_directory_work import execute,source_journal,wire
from ct_balance_log import Archive as Binary,read as read_binary,route
from ct_cold_disclosure import TreeHash
from ct_packet_log import Archive as Packets,read as read_packet
from ct_semantic_index import MAPPER
import ct_segment_log
from joint_binary_map import Archive as Joint
from packet_filters import reference
from packet_fragments import Archive as FragmentArchive
from rank_page_cover import Directory


def directory_rows(index):
    found = []
    catalogs = frozen = waiting = 0
    def include(part):
        nonlocal catalogs,waiting
        catalogs+=1
        waiting+=len(part.rows)
        found.extend((v.key,v.position,v.value) for v in part.rows)
    def include_chain(packet):
        nonlocal catalogs,waiting
        catalogs+=len(packet.parts)
        waiting+=packet.state.size
        found.extend((v.key,v.position,v.value) for part in packet.parts for v in part)
    for node in index.pages.values():
        for queue in node.queues.values():
            if isinstance(queue,FragmentArchive):
                include_chain(queue)
            else:
                for part in queue.runs:
                    include(part)
        for fifo in node.ready.values():
            for packet in fifo:
                frozen += 1
                if isinstance(packet,FragmentArchive):
                    include_chain(packet)
                else:
                    for part in packet.partial.runs:
                        include(part)
                    include(packet.last)
    for k,posting in index.postings.items():
        found.extend((k,p,index.value_at(k,p)) for p in posting.positions)
    return found,dict(pages=len(index.pages),nonempty_child_entries=sum(len(n.queues) for n in index.pages.values()),
                frozen_packets=frozen,live_run_catalogs=catalogs,pending_rows=waiting,
                finalized_keys=len(index.postings),finalized_rows=len(found)-waiting)


def inventory(archive,expected,records):
    index = archive.directory if isinstance(archive,ct_segment_log.Archive) else archive.index
    found,stats=directory_rows(index)
    if isinstance(archive,ct_segment_log.Archive):
        markers=[s.marker for book in archive.books.values() for s in book.segments]
        assert sorted(found)==sorted((m.key,m.position,m.value) for m in markers)
        found=[(k,p,h) for k,book in archive.books.items() for s in book.segments
               for p,h in zip(s.positions,s.hashes,strict=True)]
        stats["raw_incidences"]=len(found)
        stats["markers"]=len(markers)
        stats["segments_with_multiple_occurrences"]=sum(m.position%2 for m in markers)
        stats["internal_segment_nodes"]=len(found)-len(markers)
    truth = [(route(k),p,TreeHash.leaf(records[p])) for k,pos in expected.items() for p in pos]
    assert sorted(truth)==sorted(found) and index.incoming.state.size==0
    return stats


def compare(args):
    data = args.corpus.read_bytes()
    verifier=[sys.executable,args.verifier] if args.ct else [args.verifier]
    subprocess.run([*verifier,"verify-prefix"],input=data,check=True,capture_output=True)
    corpus = json.loads(data)
    cuts = sorted(set(args.cuts))
    block = args.block
    windows = [(x-args.window,x) for x in cuts]
    assert cuts and 0<args.window<=cuts[0] and block>0 and all(s%block==e%block==0 for s,e in windows)
    assert all(a[1]<=b[0] for a,b in zip(windows,windows[1:])) and cuts[-1]<=len(corpus["Texts"])
    records = [b64decode(v,validate=True) for v in corpus["Texts"][:cuts[-1]]]
    mapper = sha256(args.wasm.read_bytes()).digest()
    assert mapper.hex()==(MAPPER.hex() if args.ct else "2c76dc5b91c0abd769bca876d224aaf7eb8d675873246787819bdba47bae2423")
    labels = []
    with policy(args.reader,args.wasm,mapper) as project:
        for i in range(0,len(records),256):
            labels.extend(project(records[i:i+256]))
    positions,truth = {},Directory(TreeHash,True)
    for i,(raw,keys) in enumerate(zip(records,labels,strict=True)):
        truth.append_leaf(TreeHash.leaf(raw))
        for key in set(keys):
            positions.setdefault(key,[]).append(i)
    profiles = {
        "single":Binary(1,mapper,merkle=True),
        "joint":Joint(mapper),
        "packet":Packets(args.bits,tuple(args.bases),mapper,greedy=True,block_root=True,splice=True),
    }
    if args.fused:
        profiles["fused"] = Packets(args.bits,tuple(args.bases),mapper,greedy=True,block_root=True,splice=True,fuse=True)
    if args.filtered:
        profiles["filtered"] = Packets(args.bits,tuple(args.bases),mapper,greedy=True,block_root=True,
                                       splice=True,fuse=True,filters=reference())
    if args.priority:
        profiles["priority"] = Packets(args.bits,tuple(args.bases),mapper,greedy=True,block_root=True,
                                       splice=True,fuse=True,priority=True)
        profiles["priority-filtered"] = Packets(args.bits,tuple(args.bases),mapper,greedy=True,block_root=True,
                                                splice=True,fuse=True,filters=reference(),priority=True)
    if args.fragment_chain:
        profiles["chain"] = Packets(args.bits,tuple(args.bases),mapper,greedy=True,block_root=True,
                                    splice=True,fuse=True,priority=True,chain=True)
        profiles["chain-filtered"] = Packets(args.bits,tuple(args.bases),mapper,greedy=True,block_root=True,
                                             splice=True,fuse=True,filters=reference(),priority=True,chain=True)
    if args.segments:
        assert len(args.bases)==1
        for mode in ("single","joint","packet"):
            profiles["seg-"+mode]=ct_segment_log.Archive(args.bits,tuple(args.bases),mapper,kind=mode)
        profiles["seg-filtered"]=ct_segment_log.Archive(args.bits,tuple(args.bases),mapper,filters=reference())
    results = []
    args.output.mkdir(parents=True,exist_ok=True)
    select={0,*(s for s,_ in windows)}
    def measure(name,start,tape,source,expected,count):
        with TemporaryDirectory() as tmp:
            cycles=execute(args.host,args.image,Path(tmp),1,tape,source,expected)
        return dict(profile=name,first=start,rows=block,incidences=count,cycles=cycles,witness_bytes=len(tape))
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        pending=deque()
        for i in range(0,len(records),block):
            raws,names=records[i:i+block],labels[i:i+block]
            source=source_journal(mapper,raws,names)
            sampled=any(lo<=i<hi for lo,hi in windows)
            target=args.output/f"block-{i}"
            if i in select:
                target.mkdir(exist_ok=True)
                contents = len(raws).to_bytes(4,"little")+b"".join(len(v).to_bytes(4,"little")+v for v in raws)
                (target/"source.input").write_bytes(contents)
                (target/"source.expected").write_bytes(source)
            for name,model in profiles.items():
                tape,before,after = model.prepare(raws,names,source)
                assert model.raw.root()==truth.at(i+block).root
                expected=b"BRSTEP01"+mapper+model.code+before.encode()+after.encode()
                if i in select:
                    (target/f"{name}.input").write_bytes(tape)
                    (target/f"{name}.expected").write_bytes(expected)
                if sampled:
                    count=sum(len(set(ks)) for ks in names)
                    pending.append(pool.submit(measure,name,i,tape,source,expected,count))
                    if len(pending)>=args.workers*3:
                        results.append(pending.popleft().result())
            assert profiles["single"].state==profiles["joint"].state
            if args.segments:
                assert profiles["seg-single"].state==profiles["seg-joint"].state
            if args.fused:
                assert profiles["fused"].state==profiles["packet"].state
        results.extend(job.result() for job in pending)
    actual=inventory(profiles["packet"],positions,records)
    additional_storage={name:inventory(model,positions,records) for name,model in profiles.items()
                        if name in ("priority-filtered","chain-filtered","seg-packet","seg-filtered")}
    for base in (profiles["single"],profiles["joint"]):
        assert {k:p.positions for k,p in base.postings.items()}==positions
    queries=[]
    keys=sorted(positions)[::max(1,len(positions)//9)]+[b"public-prefix.absent."]
    for pin in sorted({0,*cuts,*(s for s,_ in windows)}):
        original=truth.at(pin).root
        for k in keys:
            for lo in (0,pin//2):
                pos=positions.get(k,[])
                target=tuple((j,records[j]) for j in pos[bisect_left(pos,lo):bisect_left(pos,pin)])
                for latest in (False,True):
                    shared=None
                    for name,model in profiles.items():
                        proof=model.evidence(pin,k,lo,pin,latest)
                        args1=(model.state,pin,original,k,lo,pin,latest,proof)
                        if name.startswith("seg-"):
                            answer=ct_segment_log.read(model.profile,*args1)
                        elif name not in ("single","joint"):
                            answer=read_packet(model.profile,*args1)
                        else:
                            answer=read_binary(model.state,1,*args1[1:],merkle=True)
                        assert answer==(target[-1:] if latest else target)
                        n=len(cbor2.dumps(wire(proof),canonical=True))
                        if name=="single":
                            shared=n
                        elif name=="joint":
                            assert n==shared
                        queries.append(dict(profile=name,pin=pin,returned=len(answer),latest=latest,bytes=n))
    summary={}
    for name in profiles:
        own=[r for r in results if r["profile"]==name]
        q=[r["bytes"] for r in queries if r["profile"]==name and r["pin"] and not r["returned"]]
        summary[name]=dict(cycles=sum(r["cycles"] for r in own),witness_bytes=sum(r["witness_bytes"] for r in own),
                           median_cycles=median(r["cycles"] for r in own),max_cycles=max(r["cycles"] for r in own),
                           nonempty_pin_absent_or_empty_median_bytes=median(q))
    return dict(corpus=sha256(data).hexdigest(),dataset="ct" if args.ct else "sumdb",mapper=mapper.hex(),root=truth.root().hex(),records=len(records),
                distinct=len(positions),source_check="exposed original mapper assumption in DIRWORK1 journal",
                block=block,cuts=cuts,window=args.window,bits=args.bits,bases=args.bases,storage=actual,
                additional_storage=additional_storage,summary=summary,measurements=results,queries=queries)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for field in ("verifier","corpus","reader","wasm","host","image","output"):
        p.add_argument(field,type=Path)
    p.add_argument("--cuts",type=int,nargs="+",default=[8192,32768])
    p.add_argument("--window",type=int,default=2048)
    p.add_argument("--block",type=int,default=16)
    p.add_argument("--bits",type=int,default=2)
    p.add_argument("--bases",type=int,nargs="+",default=[4,4])
    p.add_argument("--workers",type=int,default=4)
    p.add_argument("--fused",action="store_true")
    p.add_argument("--filtered",action="store_true")
    p.add_argument("--priority",action="store_true")
    p.add_argument("--fragment-chain",action="store_true")
    p.add_argument("--ct",action="store_true",help="use the pinned RFC 6962 prefix verifier and CT mapper")
    p.add_argument("--segments",action="store_true",help="apply per-key posting segments to packet and binary maps")
    args=p.parse_args()
    result=compare(args)
    (args.output/"matched.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps({k:v for k,v in result.items() if k not in ("measurements","queries")}))
