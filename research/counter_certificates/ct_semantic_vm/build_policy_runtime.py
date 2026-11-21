"""Build a policy-independent WASM source image and the matching canonical directory verifier."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess

from build_recursion import compile_layer


def build(a):
    machine = "riscv32im-risc0-zkvm-elf"
    vm = Path(__file__).resolve().parent
    out = a.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    target, rustc, host = (x.resolve() for x in (a.target,a.rustc,a.host))
    env = dict(os.environ, RUSTC=str(rustc), CARGO_TARGET_DIR=str(target))
    env["CARGO_TARGET_RISCV32IM_RISC0_ZKVM_ELF_RUSTFLAGS"] = (
        '-C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C panic=abort --cfg getrandom_backend="custom"')
    subprocess.run(["cargo","build","--locked","--release","--target",machine,"--manifest-path",
                    vm/"policy_runtime/Cargo.toml"],env=env,check=True)
    shutil.copyfile(target/machine/"release/log-policy-runtime",out/"policy.elf")
    source = subprocess.check_output([host,"pack",out/"policy.elf",out/"policy.bin"],text=True).strip()
    (out/"source.id").write_text(source+"\n")
    # This entry accepts the policy only from its explicitly exposed, independently checked source statement.
    directory = compile_layer("step",None,None,(rustc,host),target,out,"00"*32,
                              binary="checkpoint_portable",features=("stack-sha",))
    (out/"directory.id").write_text(directory+"\n")
    print(source,directory)
    if a.bulk_directory:
        bulk = compile_layer("step",None,None,(rustc,host),target,out,"00"*32,
                             binary="checkpoint_portable_bulk",features=("stack-sha",))
        (out/"directory-bulk.id").write_text(bulk+"\n")
        print(bulk)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for field in ("target","rustc","host","output"):
        p.add_argument(field,type=Path)
    p.add_argument("--bulk-directory",action="store_true")
    build(p.parse_args())
