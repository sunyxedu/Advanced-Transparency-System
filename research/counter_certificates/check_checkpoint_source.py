"""Check a real mapper manifest on records linked to the original operator's signed tree."""

import argparse
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from time import perf_counter

from check_ct_certified_service import policy
import checkpoint_manifest as cm
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path, verify_consistency
import rfc_source_batch as batches


def check(a):
    corpus = a.corpus.read_bytes()
    verifier = [sys.executable, a.verifier] if a.ct else [a.verifier]
    subprocess.run([*verifier, "verify-prefix", *(["--log",a.ct_log] if a.ct else [])],
                   input=corpus, check=True, capture_output=True)
    rows = [b64decode(v, validate=True) for v in json.loads(corpus)["Texts"]]
    mapper = sha256(a.wasm.read_bytes()).digest()
    image = a.image_id.read_text().strip()
    end = a.start+a.count
    assert 0 <= a.start < end <= len(rows)
    block = rows[a.start:end]
    tree = Directory(TreeHash, True)
    for r in rows:
        tree.append_leaf(TreeHash.leaf(r))
    with policy(a.reader, a.wasm, mapper) as project:
        labels = project(block)
    manifest, _ = cm.make(mapper, a.start, block, labels)
    roots = batches.append(a.start, tree.at(a.start).root, cm.starting_peaks(tree,a.start), a.count,
                           batches.phase(a.start,a.count), manifest.roots)
    assert roots == tree.at(end).root
    verify_consistency(end, len(rows), roots, tree.root(), consistency_path(tree.at(len(rows)), end))
    a.output.mkdir(parents=True, exist_ok=True)
    path = a.output/"source.input"
    path.write_bytes(cm.raw_input(a.start, block))
    statement = manifest.statement()
    journal = a.output/"source.expected"
    journal.write_bytes(statement)
    detached = a.output/"source.executed"
    res = subprocess.run([a.host,"execute",a.program,path,detached],check=True,capture_output=True,text=True)
    assert detached.read_bytes() == statement
    stats = dict(execution=res.stdout.strip())
    proof, report = a.output/"source.receipt", a.output/"source.json"
    if a.prove or proof.exists():
        if not proof.exists():
            temp = a.output/"source.partial-receipt"
            start = perf_counter()
            proc = subprocess.run([a.host,"prove",a.program,path,temp,"succinct"],check=True,capture_output=True,text=True)
            stats.update(seconds=perf_counter()-start, prover=proc.stdout.strip())
            assert verified_journal(a.host,image,temp) == statement
            temp.replace(proof)
        elif report.exists():
            previous = json.loads(report.read_bytes())
            assert previous.get("receipt_hash") == sha256(proof.read_bytes()).hexdigest()
            stats.update({k:previous[k] for k in ("seconds","prover") if k in previous})
        assert verified_journal(a.host,image,proof) == statement
        stats.update(receipt_hash=sha256(proof.read_bytes()).hexdigest(), receipt_bytes=proof.stat().st_size)
    result = dict(corpus_hash=sha256(corpus).hexdigest(), records_verified=len(rows), root=tree.root().hex(),
                  base=a.start, count=a.count, root_at_end=roots.hex(), policy=mapper.hex(), source_image=image,
                  incidences=sum(len(set(v)) for v in labels), groups=len(manifest.rows), raw_pieces=len(manifest.roots),
                  manifest_bytes=len(manifest.entries())+len(manifest.roots)*32, **stats)
    report.write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result),flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for field in ("verifier","corpus","reader","wasm","host","program","image_id","output"):
        p.add_argument(field,type=Path)
    p.add_argument("--start",default=0,type=int)
    p.add_argument("--count",required=True,type=int)
    p.add_argument("--ct",action="store_true")
    p.add_argument("--ct-log",choices=("argon","sabre"),default="argon")
    p.add_argument("--prove",action="store_true")
    check(p.parse_args())
