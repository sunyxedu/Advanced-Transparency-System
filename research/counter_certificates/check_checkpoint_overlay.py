"""Produce and verify a true suffix argument from an original nonempty pin and exhaust historical windows."""

import argparse
from base64 import b64decode
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import pack
import subprocess
import sys

from check_checkpoint_service import prove
from check_ct_certified_service import policy
from check_vindex_history import rejected
import checkpoint_overlay as overlay
import checkpoint_service as service
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path,verify_consistency


def check(a):
    data = a.corpus.read_bytes()
    command = [sys.executable,a.verifier,"verify-prefix","--log",a.ct_log] if a.ct else [a.verifier,"verify-prefix"]
    subprocess.run(command,input=data,check=True,capture_output=True)
    rows = [b64decode(s,validate=True) for s in json.loads(data)["Texts"]]
    tree = Directory(TreeHash,True)
    for r in rows:
        tree.append_leaf(TreeHash.leaf(r))
    left_ids = json.loads((a.main_images/"images.json").read_bytes())
    right_ids = json.loads((a.side_images/"images.json").read_bytes())
    span_ids = json.loads((a.interval_images/"interval.json").read_bytes())
    mapper = sha256(a.wasm.read_bytes()).digest()
    assert mapper.hex() == left_ids["policy"] == right_ids["policy"] == span_ids["policy"]
    assert right_ids["step"] == span_ids["step"]
    trusted = service.verified_steps(a.host,left_ids["step"],[a.main_step],mapper,a.main_mode)
    a.output.mkdir(parents=True,exist_ok=True)
    m = trusted.size
    assert m > 0 and trusted.raw == tree.at(m).root
    slices = [(block,json.loads((block/"source.json").read_bytes())) for block in a.suffix_blocks]
    end = slices[-1][1]["base"]+slices[-1][1]["count"]
    with policy(a.reader,a.wasm,mapper) as project:
        labels = project(rows[:end])
    left = service.Archive(a.main_mode,mapper,Random(42),raw_view=(tree,rows))
    prefix = verified_journal(a.host,left_ids["source"],a.prefix_block/"source.receipt")
    left.prepare(rows[:m],labels[:m],prefix)
    assert left.state == trusted
    right = service.Archive(a.side_mode,mapper,Random(42),raw_view=(tree,rows),start=m)
    journals,receipts,proofs = [],[],[]
    for block,info in slices:
        start,n = info["base"],info["count"]
        assert start == right.state.size
        raw_receipt = block/"source.receipt"
        source = verified_journal(a.host,right_ids["source"],raw_receipt)
        tape,expected = right.prepare(rows[start:start+n],labels[start:start+n],source)
        path = a.output/f"suffix-{start}.input"
        path.write_bytes(tape)
        receipt = a.output/f"suffix-{start}.receipt"
        proof = prove(a.host,a.side_images/"checkpoint_step.bin",right_ids["step"],path,receipt,expected,[raw_receipt])
        proofs.append(proof)
        journals.append(expected)
        receipts.append(receipt)
    path = a.output/"span.input"
    start_header = pack(">Q",m)+trusted.raw
    path.write_bytes(bytes([a.side_mode])+start_header+pack("<I",len(journals))+b"".join(journals))
    statement = b"CPSPAN01"+mapper+bytes([a.side_mode])+start_header+right.state.encode()
    receipt = a.output/"interval.receipt"
    aggregate = prove(a.host,a.interval_images/"checkpoint_interval.bin",span_ids["interval"],path,receipt,statement,receipts)
    span = overlay.verified_interval(a.host,span_ids["interval"],receipt,mapper,a.side_mode)
    cover = overlay.connect(a.main_mode,trusted,a.side_mode,span)
    rejected(overlay.connect,a.main_mode,trusted,a.side_mode,replace(span,raw_at_start=bytes(32)))
    rejected(service.verified_aggregate,a.host,span_ids["interval"],receipt,mapper,a.side_mode)
    rejected(service.verified_steps,a.host,right_ids["step"],receipts,mapper,a.side_mode)
    keys = sorted({k for label in labels for k in label}|{b"overlay-proof.absent."})
    reads = crossed = newer_winners = 0
    for pin in range(end+1):
        root = tree.at(pin).root
        verify_consistency(pin,len(rows),root,tree.root(),consistency_path(tree.at(len(rows)),pin))
        for key in keys:
            for low in range(pin+1):
                for high in range(low,pin+1):
                    expected = tuple((i,rows[i]) for i in range(low,high) if key in labels[i])
                    for latest in (False,True):
                        e = overlay.evidence(left,right,pin,key,low,high,latest)
                        result = overlay.read(left.p,right.p,cover,pin,root,key,low,high,latest,e)
                        assert result == (expected[-1:] if latest else expected)
                        reads += 1
                        if low < m < high:
                            crossed += 1
                            newer_winners += bool(latest and e.early is None)
                            if e.early is not None and crossed % 19 == 0:
                                rejected(overlay.read,left.p,right.p,cover,pin,root,key,low,high,latest,replace(e,early=None))
                            if crossed % 47 == 0:
                                rejected(overlay.read,left.p,right.p,cover,pin,root,key,low,high,latest,replace(e,late=None))
    result = dict(corpus=sha256(data).hexdigest(),verified_original_size=len(rows),public_original=tree.root().hex(),
                  anchor=m,end=end,main_mode=a.main_mode,side_mode=a.side_mode,reads=reads,crossed=crossed,
                  verified_later_winners=newer_winners,source_blocks=len(slices),proofs=proofs,span=aggregate)
    (a.output/"overlay.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result),flush=True)


if __name__ == "__main__":
    p=argparse.ArgumentParser()
    for field in ("verifier","corpus","reader","wasm","host","main_images","side_images","interval_images",
                  "main_step","prefix_block","output"):
        p.add_argument(field,type=Path)
    p.add_argument("suffix_blocks",nargs="+",type=Path)
    p.add_argument("--ct",action="store_true")
    p.add_argument("--ct-log",choices=("argon","sabre"),default="argon")
    p.add_argument("--main-mode",type=int,default=3)
    p.add_argument("--side-mode",type=int,default=6)
    check(p.parse_args())
