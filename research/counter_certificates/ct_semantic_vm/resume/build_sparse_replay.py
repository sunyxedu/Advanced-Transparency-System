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
EXECUTOR = "c4eeb2406fca1909a088fdd65615d5b460522a336f6d8ad58a5760af4ab1eb66"


def metadata(manifest, env, locked):
    flags = ["--locked"] if locked else []
    host, = [s.removeprefix("host: ") for s in subprocess.check_output(["rustc","-vV"],text=True).splitlines()
             if s.startswith("host: ")]
    data = subprocess.check_output(["cargo","metadata","--offline",*flags,"--filter-platform",host,"--format-version","1",
                                    "--manifest-path",manifest],env=env)
    return json.loads(data)["packages"]


def build(out, target, scoped=False):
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
        pager = text[:a]+(HERE/"sparse_page_tables.rs.in").read_text()+"\n"+text[b:c]+text[d:]
        if scoped:
            pager = pager.replace("pub(crate) struct PagedMemory {", """pub(crate) struct PagedMemory {
    pub(crate) scope_stamp: u32,
    pub(crate) scope_discover: bool,
    pub(crate) scope_dirty: BTreeSet<u32>,
    pub(crate) scope_times: BTreeMap<u32, (u32, Option<u32>)>,""")
            pager = pager.replace("page_table: PageTable::new(),", """page_table: PageTable::new(),
            scope_stamp: u32::MAX,
            scope_discover: false,
            scope_dirty: BTreeSet::new(),
            scope_times: BTreeMap::new(),""")
            pager = pager.replace("tracing::trace!(\"fixup: {node_idx:#010x}: {goal:?}\");",
                                  """if self.scope_stamp != u32::MAX {
            self.scoped_fixup(node_idx, goal);
            return;
        }
        tracing::trace!("fixup: {node_idx:#010x}: {goal:?}");""")
            pager += "\n" + (HERE/"scoped_pager.rs.in").read_text()
            executor = file.with_name("executor.rs")
            if sha256(executor.read_bytes()).hexdigest() != EXECUTOR:
                raise ValueError("the supplied executor differs from the analyzed execution loop")
            source = executor.read_text()
            source = source.replace("    initial_image: MemoryImage,\n    pager: PagedMemory,",
                                    "    initial_image: MemoryImage,\n    scope_in_step: bool,\n"
                                    "    scope_scratch: [u64; 4],\n    pager: PagedMemory,")
            source = source.replace("            initial_image: image,",
                                    "            initial_image: image,\n            scope_in_step: false,\n"
                                    "            scope_scratch: [0; 4],")
            for signature, hook in (
                    ("fn load_u32(&mut self, op: LoadOp, addr: WordAddr) -> Result<u32> {",
                     "self.observe_scope_word(addr, false);"),
                    ("fn store_u32(&mut self, addr: WordAddr, word: u32) -> Result<()> {",
                     "self.observe_scope_word(addr, true);"),
                    ("fn peek_page(&mut self, page_idx: u32) -> Result<Vec<u8>> {",
                     "if self.scope_in_step && page_idx == SUSPEND_PC_ADDR.waddr().page_idx() { "
                     "self.scope_scratch[0] += 1; self.scope_scratch[2] += 1; }")):
                source = source.replace(signature, signature + "\n        " + hook)
            executor.write_text(source + "\n" + (HERE/"scoped_executor.rs.in").read_text())
        file.write_text(pager)
        driver = staging/"driver"
        shutil.copytree(HERE/"src",driver/"src")
        name = "scoped_prefix_vm" if scoped else "sparse_prefix_vm"
        (driver/"src/bin/checked_prefix_vm.rs").rename(driver/"src/bin"/(name+".rs"))
        if scoped:
            shutil.copy(HERE/"scoped_driver.rs.in",driver/"src/vm_scope_engine.rs")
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
        flags = ["--offline","--locked","--release","--manifest-path",manifest,"--bin",name]
        subprocess.run(["cargo","test",*flags],env=env,check=True)
        subprocess.run(["cargo","build",*flags],env=env,check=True)
        binary = out/name
        shutil.copy2(target/"release"/name,binary)
        print(sha256(binary.read_bytes()).hexdigest(),binary)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("output",type=Path)
    p.add_argument("target",type=Path)
    p.add_argument("--scoped", action="store_true", help="derive segment paging from its first-access times")
    a = p.parse_args()
    build(a.output.resolve(),a.target.resolve(),a.scoped)
