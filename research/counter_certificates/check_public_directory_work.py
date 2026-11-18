"""Paired update work on predeclared windows of an authenticated public Go checksum prefix."""

import argparse
from base64 import b64decode
from bisect import bisect_left
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import fields,is_dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
from statistics import median
import subprocess
from tempfile import TemporaryDirectory
import cbor2

from check_ct_certified_service import policy
from ct_balance_log import Archive,read
from ct_cold_disclosure import TreeHash
from ct_semantic_epoch import Archive as VIndexArchive, CountedSource, read_counted
from ct_semantic_index import SourceIndex
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path


def wire(value):
    if is_dataclass(value):
        return [wire(getattr(value,f.name)) for f in fields(value)]
    if isinstance(value,(tuple,list)):
        return [wire(v) for v in value]
    return value


def source_journal(mapper,records,keys):
    state = SourceIndex(records,keys).anchor()
    return b"CTVX0001"+mapper+state.size.to_bytes(8,"big")+state.raw+state.native+state.payload


def execute(host,image,work,mode,tape,source,expected):
    data, journal = work/"private",work/"journal"
    data.write_bytes(bytes([mode])+tape)
    run = subprocess.run([host,"execute",image,data,journal],check=True,capture_output=True,text=True)
    assert journal.read_bytes() == b"DIRWORK1"+source+expected
    return int(re.search(r"user_cycles=(\d+)",run.stdout).group(1))


def batches(cuts,window,warm_block):
    i = 0
    for end in cuts:
        start = end-window
        while i < end:
            sampled = i>=start
            stop = i+1 if sampled else min(start,i+warm_block)
            yield i,stop,end,sampled
            i = stop


def check(a,work,pool):
    source_bytes = a.corpus.read_bytes()
    subprocess.run([a.prefix_verifier,"verify-prefix"],input=source_bytes,check=True,capture_output=True)
    corpus = json.loads(source_bytes)
    records = [b64decode(row,validate=True) for row in corpus["Texts"]]
    mapper = sha256(a.wasm.read_bytes()).digest()
    cuts = sorted(set(a.cut))
    assert cuts and 0 < a.window <= cuts[0] and cuts[-1] == len(records)
    assert all(a.window <= hi-lo for lo,hi in zip(cuts,cuts[1:]))
    starts = {end-a.window for end in cuts}
    labels = []
    with policy(a.reader,a.wasm,mapper) as project:
        for i in range(0,len(records),256):
            labels.extend(project(records[i:i+256]))
    truth = Directory(TreeHash,True)
    positions = {}
    for i,(record,row) in enumerate(zip(records,labels,strict=True)):
        truth.append_leaf(TreeHash.leaf(record))
        for key in set(row):
            positions.setdefault(key,[]).append(i)
    reference = VIndexArchive(mapper)
    models = [Archive(bits,mapper,replay=True) for bits in a.bits]
    seen, measurements, exported, outstanding = set(),[],set(),deque()
    def measure(sample,programs,source):
        with TemporaryDirectory(dir=work) as td:
            for bits,tape,expected in programs:
                cycles = execute(a.host,a.image,Path(td),int(bits is not None),tape,source,expected)
                if bits is None:
                    sample["reference_cycles"] = cycles
                else:
                    sample["candidates"][bits]["cycles"] = cycles
        return sample
    for i,stop,end,sampled in batches(cuts,a.window,a.warm_block):
        raw,keys = records[i:stop],labels[i:stop]
        source = source_journal(mapper,raw,keys)
        tape,old,new,_ = reference.prepare(raw,keys,source)
        expected = b"CTSTEP02"+mapper+old.encode()+new.encode()
        assert new.raw == truth.at(stop).root
        sample,programs = {},[]
        if sampled:
            fresh = set(keys[0])-seen
            sample = dict(position=i,keys=len(set(keys[0])),new_keys=len(fresh),reference_bytes=len(tape),candidates={})
            programs.append((None,tape,expected))
        selected = None
        if sampled and a.export is not None and keys[0]:
            primary = models[-1].directory.rows[0,0].header
            closure = primary.pending+1 >= max(1,primary.occupied)
            # The public single-record Go mapper has at most one distinct key on this prefix.
            assert len(set(keys[0])) == 1
            category = (end,closure)
            if category not in exported:
                exported.add(category)
                selected = a.export/f"{end}-{'closure' if closure else 'ordinary'}"
                selected.mkdir(parents=True,exist_ok=True)
                selected.joinpath("source.input").write_bytes((1).to_bytes(4,"little")+len(raw[0]).to_bytes(4,"little")+raw[0])
                selected.joinpath("source.expected").write_bytes(source)
                selected.joinpath("reference.input").write_bytes(tape)
                selected.joinpath("reference.expected").write_bytes(expected)
                selected.joinpath("position").write_text(str(i)+"\n")
        for model in models:
            was = model.directory.rows[0,0].header
            tape,before,after = model.prepare(raw,keys,source)
            assert after.size == stop and model.raw.root() == new.raw
            if sampled:
                expected = b"BRSTEP01"+mapper+model.code+before.encode()+after.encode()
                programs.append((model.layout.bits,tape,expected))
                sample["candidates"][model.layout.bits] = dict(witness_bytes=len(tape),
                    root_closure=bool(keys[0]) and model.directory.rows[0,0].header.pending == 0,
                    pending_before=was.pending,base_slots_before=was.occupied)
                if selected is not None:
                    selected.joinpath(f"candidate-{model.layout.bits}.input").write_bytes(tape)
                    selected.joinpath(f"candidate-{model.layout.bits}.expected").write_bytes(expected)
        if sampled:
            outstanding.append(pool.submit(measure,sample,programs,source))
            if len(outstanding) >= 4*a.workers:
                measurements.append(outstanding.popleft().result())
        seen.update(k for row in keys for k in row)

    measurements.extend(f.result() for f in outstanding)
    counted = CountedSource(SourceIndex(records,labels))
    reads = 0
    packets = []
    test_keys = sorted(positions)[::max(1,len(positions)//9)]+[b"public-prefix.absent."]
    for model in models:
        assert set(model.postings) == set(positions)
        assert all(model.postings[k].positions == v for k,v in positions.items())
        for pin in sorted({0,*cuts,*starts}):
            root = truth.at(pin).root
            for k in test_keys:
                for lo in (0,pin//2):
                    values = positions.get(k,[])
                    rows = [(j,records[j]) for j in values[bisect_left(values,lo):bisect_left(values,pin)]]
                    for latest in (False,True):
                        proof = model.evidence(pin,k,lo,pin,latest)
                        correct = tuple(rows[-1:] if latest else rows)
                        assert read(model.state,model.layout.bits,pin,root,k,lo,pin,latest,proof,replay=True) == correct
                        reference_proof = counted.query(k,lo,pin,latest)
                        consistency = consistency_path(truth.at(len(records)),pin)
                        assert read_counted(reference.state,pin,root,k,lo,pin,latest,reference_proof,consistency) == correct
                        packets.append(dict(bits=model.layout.bits,pin=pin,latest=latest,returned=len(correct),
                                            proposed_bytes=len(cbor2.dumps(wire(proof),canonical=True)),
                                            reference_bytes=len(cbor2.dumps(wire((reference_proof,consistency)),canonical=True))))
                        reads += 1
    summary = []
    for bits in a.bits:
        for name,group in [("all",measurements),("keyed",[m for m in measurements if m["keys"]]),
                           ("no_keys",[m for m in measurements if not m["keys"]])]:
            if group:
                new = [m["candidates"][bits]["cycles"] for m in group]
                old = [m["reference_cycles"] for m in group]
                summary.append(dict(bits=bits,group=name,count=len(group),proposed_total=sum(new),reference_total=sum(old),
                                    proposed_median=median(new),reference_median=median(old),fewer_cycles=sum(x<y for x,y in zip(new,old))))
    packet_summary = []
    for bits in a.bits:
        zero = [p for p in packets if p["bits"] == bits and not p["returned"]]
        packet_summary.append(dict(bits=bits,empty_answers=len(zero),proposed_median_bytes=median(p["proposed_bytes"] for p in zero),
                                   reference_median_bytes=median(p["reference_bytes"] for p in zero)))
    return dict(records=len(records),bytes=sum(map(len,records)),distinct_keys=len(positions),
                key_count_histogram=dict(Counter(len(set(row)) for row in labels)),root=truth.root().hex(),
                signed_tree_size=int(b64decode(corpus["SignedHead"]).splitlines()[1]),policy=mapper.hex(),
                corpus_hash=sha256(source_bytes).hexdigest(),cuts=cuts,window=a.window,warm_block=a.warm_block,history_checks=reads,
                diagnostic_sha256=sha256(a.image.read_bytes()).hexdigest(),
                summaries=summary,packet_summaries=packet_summary,packets=packets,samples=measurements)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for name in ("prefix_verifier","corpus","reader","wasm","host","image","output"):
        p.add_argument(name,type=Path)
    p.add_argument("--cut",type=int,nargs="+",required=True)
    p.add_argument("--window",type=int,default=32)
    p.add_argument("--warm-block",type=int,default=256)
    p.add_argument("--export",type=Path)
    p.add_argument("--workers",type=int,default=1)
    p.add_argument("--bits",type=int,nargs="+",default=[4,8])
    args = p.parse_args()
    assert args.warm_block > 0 and args.workers > 0 and args.bits
    with TemporaryDirectory() as scratch, ThreadPoolExecutor(max_workers=args.workers) as pool:
        result = check(args,Path(scratch),pool)
    args.output.write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps({k:v for k,v in result.items() if k not in ("samples","packets")}))
