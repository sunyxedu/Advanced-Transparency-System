"""Frame signed original data for a persistent raw mapper and a fresh stateless directory VM."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import pack

from check_ct_certified_service import policy
import checkpoint_manifest as manifest
import checkpoint_service as service
from rfc_catalog_query import consistency_path, verify_consistency
from source_public_sample import load


def prepare(a):
    sample = load(a.corpus.read_bytes(), a.verifier, a.ct_log)
    if sample.base != 0 or not a.cuts or a.cuts[-1] > sample.end or not all(x < y for x,y in zip([0]+a.cuts, a.cuts)):
        raise ValueError("expected increasing cuts in an authenticated genesis prefix")
    policy_id = sha256(a.wasm.read_bytes()).digest()
    writer = service.Archive(a.mode, policy_id, Random(637), raw_view=(sample.tree,sample.rows))
    records = []
    a.output.mkdir(parents=True, exist_ok=True)
    with policy(a.reader, a.wasm, policy_id) as project:
        for i, end in enumerate(a.cuts):
            before = writer.state
            raw = sample.slice(before.size,end)
            names = []
            for record in raw:
                names.extend(project([record]))
            m, heads = manifest.make(policy_id,before.size,raw,names,tree_catalogue=a.tree_catalogue)
            source = m.statement()
            tape, change = writer.ingest(m, heads, source, stride=None if a.bulk_directory else 1)
            directory = a.output/str(i)
            directory.mkdir(exist_ok=True)
            for name, data in (("source.input",manifest.raw_input(before.size,raw,tree_catalogue=a.tree_catalogue)),("source.journal",source),
                               ("directory.input",tape),("directory.journal",b"CPWORK01"+source+change)):
                (directory/name).write_bytes(data)
            verify_consistency(end,sample.end,writer.state.raw,sample.tree.at(sample.end).root,
                               consistency_path(sample.tree.at(sample.end),end))
            records.append(dict(base=before.size,end=end,source_bytes=sum(len(row) for row in raw),
                                incidences=sum(len(set(keys)) for keys in names),before=before.encode().hex(),
                                after=writer.state.encode().hex()))
    summary = dict(policy=policy_id.hex(), origin=a.ct_log or "sum.golang.org", signed_size=sample.signed_size, verified_sample_size=sample.end,
                   mode=a.mode, frames=records)
    (a.output/"frames.json").write_text(json.dumps(summary,indent=2)+"\n")
    for role in ("source","directory"):
        with (a.output/(role+".inputs")).open("w") as stream:
            for i in range(len(records)):
                base = (a.output/str(i)).resolve()
                print(json.dumps([str(base/(role+".input")),str(base/(role+".journal"))]),file=stream)
    if a.with_interpreter:
        code = a.wasm.read_bytes()
        (a.output/"boot.input").write_bytes(b"CPBOOT01"+pack("<I",len(code))+code)
        (a.output/"boot.journal").write_bytes(b"CPWASM01"+policy_id)
        boot = [str((a.output/f"boot.{ext}").resolve()) for ext in ("input","journal")]
        (a.output/"interpreted.inputs").write_text(json.dumps(boot)+"\n"+(a.output/"source.inputs").read_text())
    print(len(records), writer.state.encode().hex())


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for name in ("corpus","verifier","reader","wasm","output"):
        p.add_argument(name,type=Path)
    p.add_argument("--ct-log",choices=("sabre","argon"))
    p.add_argument("--mode",type=int,choices=(4,9),default=9)
    p.add_argument("--cuts",type=int,nargs="+",required=True)
    p.add_argument("--with-interpreter",action="store_true")
    p.add_argument("--tree-catalogue",action="store_true")
    p.add_argument("--bulk-directory",action="store_true")
    prepare(p.parse_args())
