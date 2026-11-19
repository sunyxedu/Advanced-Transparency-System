"""Time genuine source-backed transitions at preselected signed-log cuts, replaying their predecessor states."""

import argparse
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import subprocess
import sys

from check_checkpoint_service import prove
from check_ct_certified_service import policy
import checkpoint_manifest as cm
import checkpoint_service as service
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path,verify_consistency


def check(a):
    corpus = a.corpus.read_bytes()
    verifier = ([sys.executable,a.verifier,"verify-prefix","--log",a.ct_log] if a.ct else
                [a.verifier,"verify-prefix"])
    subprocess.run(verifier,input=corpus,check=True,capture_output=True)
    fingerprint = sha256(corpus).hexdigest()
    raw = [b64decode(v,validate=True) for v in json.loads(corpus)["Texts"]]
    meta = json.loads((a.source/"source.json").read_bytes())
    at, n = meta["base"], meta["count"]
    assert n == 16 and at%16 == 0 and at+n <= len(raw)
    ids = json.loads((a.images/"images.json").read_bytes())
    mapper = sha256(a.wasm.read_bytes()).digest()
    assert ids["source"] == meta["source_image"] and mapper.hex() == ids["policy"] == meta["policy"]
    receipt = a.source/"source.receipt"
    source = verified_journal(a.host,ids["source"],receipt)
    assert source == (a.source/"source.expected").read_bytes()
    tree = Directory(TreeHash,True)
    for r in raw:
        tree.append_leaf(TreeHash.leaf(r))
    assert tree.at(at+n).root.hex() == meta["root_at_end"]
    models = {mode:service.Archive(mode,mapper,Random(0x4e504c47),raw_view=(tree,raw)) for mode in a.modes}
    args = {}
    labels = []
    with policy(a.reader,a.wasm,mapper) as project:
        for i in range(0,at+n,256):
            labels.extend(project(raw[i:min(at+n,i+256)]))
    for i in range(0,at+n,16):
        records, tags = raw[i:i+16],labels[i:i+16]
        expected, payloads = cm.make(mapper,i,records,tags)
        public = expected.statement()
        for mode,m in models.items():
            assert m.state.raw == tree.at(i).root
            witness, journal = m.ingest(expected,payloads,public)
            if i == at:
                assert expected.statement() == source and m.state.raw == tree.at(i+16).root
                args[mode] = witness,journal
    for i in (at,at+16):
        verify_consistency(i,len(raw),tree.at(i).root,tree.root(),consistency_path(tree.at(len(raw)),i))
    for left,right in ((1,3),(2,4)):
        if left in models and right in models:
            assert args[left][1][41:] == args[right][1][41:]
    a.output.mkdir(parents=True,exist_ok=True)
    results = {}
    for mode in a.modes:
        tape,journal = args[mode]
        path = a.output/f"{mode}.input"
        path.write_bytes(tape)
        detached = a.output/f"{mode}.executed"
        cmd = [a.host,"execute",a.images/"checkpoint_step.bin",path,detached,receipt]
        exec_info = subprocess.run(cmd,check=True,capture_output=True,text=True)
        assert detached.read_bytes() == journal
        stats = prove(a.host,a.images/"checkpoint_step.bin",ids["step"],path,
                      a.output/f"{mode}.receipt",journal,[receipt])
        results[mode] = dict(execution=exec_info.stdout.strip(),witness_bytes=len(tape),**stats)
        print(mode,json.dumps(results[mode]),flush=True)
        report = dict(start=at,records=16,preceding_rows_independently_replayed=at,public_records=len(raw),
                      signed_corpus=fingerprint,raw_root=tree.root().hex(),old_raw=tree.at(at).root.hex(),
                      new_raw=tree.at(at+16).root.hex(),source=meta,step_image=ids["step"],
                      mode_order=a.modes,results=results)
        (a.output/"pairs.json").write_text(json.dumps(report,indent=2)+"\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for name in ("verifier","corpus","reader","wasm","host","images","source","output"):
        p.add_argument(name,type=Path)
    p.add_argument("--ct",action="store_true")
    p.add_argument("--ct-log",choices=("argon","sabre"),default="argon")
    p.add_argument("--modes",nargs="+",type=int,choices=range(1,7),default=(3,4,1,2))
    check(p.parse_args())
