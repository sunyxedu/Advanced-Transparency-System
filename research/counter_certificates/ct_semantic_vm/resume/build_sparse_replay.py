"""Build the deterministic sparse-space checker from the locked SDK in an isolated staging directory."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory


HERE = Path(__file__).resolve().parent
PAGER = "b1d9bb287ee1cc4eae52123c2f2b9be5baffa4e278c1dcb231af6601ee19a096"


def metadata(manifest, env, locked):
    flags = ["--locked"] if locked else []
    host, = [s.removeprefix("host: ") for s in subprocess.check_output(["rustc","-vV"],text=True).splitlines()
             if s.startswith("host: ")]
    data = subprocess.check_output(["cargo","metadata","--offline",*flags,"--filter-platform",host,"--format-version","1",
                                    "--manifest-path",manifest],env=env)
    return json.loads(data)["packages"]


def build(out, target):
    out.mkdir(parents=True,exist_ok=True)
    env = dict(os.environ,CARGO_TARGET_DIR=str(target))
    before = metadata(HERE/"Cargo.toml",env,True)
    crate, = [p for p in before if p["name"] == "risc0-circuit-rv32im" and p["version"] == "4.1.0"]
    with TemporaryDirectory(dir=out) as name:
        staging = Path(name)
        archive = staging/"rv32im"
        shutil.copytree(Path(crate["manifest_path"]).parent,archive)
        file = archive/"src/execute/pager.rs"
        data = file.read_bytes()
        if sha256(data).hexdigest() != PAGER:
            raise ValueError("the supplied pager differs from the version analyzed for this representation")
        text = data.decode().replace("use bit_vec::BitVec;\n","")
        a = text.index("#[derive(Debug)]\npub(crate) struct PageStates")
        b = text.index("#[test]\nfn page_states()",a)
        c = text.index("struct PageTable {",b)
        d = text.index("#[test]\nfn page_table()",c)
        file.write_text(text[:a]+(HERE/"sparse_page_tables.rs.in").read_text()+"\n"+text[b:c]+text[d:])
        driver = staging/"driver"
        shutil.copytree(HERE/"src",driver/"src")
        (driver/"src/bin/checked_prefix_vm.rs").rename(driver/"src/bin/sparse_prefix_vm.rs")
        shutil.copy(HERE/"Cargo.lock",driver/"Cargo.lock")
        manifest = driver/"Cargo.toml"
        manifest.write_text((HERE/"Cargo.toml").read_text()+
                            '\n[patch.crates-io]\nrisc0-circuit-rv32im = { path = "../rv32im" }\n')
        after = metadata(manifest,env,False)
        def dependencies(entries):
            return {(p["name"],p["version"],p["source"]) for p in entries
                    if p["name"] not in ("ct-semantic-continuation","risc0-circuit-rv32im")}
        if dependencies(before) != dependencies(after):
            raise ValueError("unexpected dependency changes in the sparse checker")
        flags = ["--offline","--locked","--release","--manifest-path",manifest,"--bin","sparse_prefix_vm"]
        subprocess.run(["cargo","test",*flags],env=env,check=True)
        subprocess.run(["cargo","build",*flags],env=env,check=True)
        binary = out/"sparse_prefix_vm"
        shutil.copy2(target/"release/sparse_prefix_vm",binary)
        print(sha256(binary.read_bytes()).hexdigest(),binary)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("output",type=Path)
    p.add_argument("target",type=Path)
    a = p.parse_args()
    build(a.output.resolve(),a.target.resolve())
