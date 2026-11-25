"""Build the cut-verifying image from its own committed, isolated checkout."""

import argparse
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile

from build_ordered_catalog_source import VM


GUEST = "ordered_catalog_cut_source"
AREA = Path("tmp/carry-cut-splice-2026-11-25").resolve()
SCRATCH = Path("/dev/shm/ats-carry-cut-splice-guest")


def build(out, scratch, revision):
    repo = Path(__file__).resolve().parents[2]
    rev = subprocess.check_output(["git", "rev-parse", revision + "^{commit}"], cwd=repo, text=True).strip()
    checkout = scratch / rev / "checkout"
    checkout.mkdir(parents=True, exist_ok=True)
    packed = subprocess.check_output(["git", "archive", rev, VM], cwd=repo)
    with tarfile.open(fileobj=BytesIO(packed)) as archive:
        archive.extractall(checkout, filter="data")
    vm = checkout / VM
    runtime = repo / "tmp/ct-semantic-vm-2026-11-18"
    tools = (runtime / "rust/bin/rustc", runtime / "target/release/ct-semantic-host")
    sys.path.insert(0, str(vm))
    from build_recursion import compile_layer
    os.environ["CARGO_NET_OFFLINE"] = "true"
    out.mkdir(parents=True, exist_ok=True)
    image = compile_layer("step", None, None, tools, scratch/"target", out, "00"*32, binary=GUEST)
    (out/(GUEST+".id")).write_text(image+"\n")
    dependencies = ["Cargo.toml", "Cargo.lock", "step/Cargo.toml", "checkpoint_hash.rs",
                    "step/src/bin/monotone_graph/wire.rs", f"step/src/bin/{GUEST}/main.rs",
                    f"step/src/bin/{GUEST}/catalog.rs"]
    report = dict(revision=rev, image=image, program_sha256=sha256((out/(GUEST+".bin")).read_bytes()).hexdigest(),
                  sources={f: sha256((vm/f).read_bytes()).hexdigest() for f in dependencies})
    (out/"build.json").write_text(json.dumps(report, indent=2)+"\n")
    print(json.dumps(report), flush=True)


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--revision", default="HEAD")
    args.add_argument("--out", type=Path, default=AREA/"approved")
    args.add_argument("--scratch", type=Path, default=SCRATCH)
    options = args.parse_args()
    build(options.out.resolve(), options.scratch.resolve(), options.revision)
