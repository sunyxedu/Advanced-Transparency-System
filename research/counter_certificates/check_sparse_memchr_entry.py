"""Run the actual generated C memchr before and after guard substitution, with real WABT bounds traps."""

import argparse
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from memchr_wasm_guard import ROOT as DENSE, function_body
from partial_wasm_guard import TOOLS
from sparse_memchr_wasm_guard import ROOT, build


def run(base):
    with TemporaryDirectory(dir=ROOT) as temp:
        path = Path(temp)
        build(path, baseline=base)
        _, _, old = function_body((base / "ctmap_1.c").read_text())
        original = old.replace("u32 w2c_ctmap_f131(", "static u32 original_f131(", 1)
        altered = (path / "audited-function.inc").read_text()
        # Both wrappers call exactly the originally translated instruction body; only the second
        # contains the production in-bounds sparse fast path and licensed fallback memory loads.
        wrapper = """
extern void relay_observed_trap(uint32_t code) __attribute__((noreturn));
void wasm_rt_trap(wasm_rt_trap_t code) { relay_observed_trap((uint32_t)code); }
uint32_t original_or_sparse(unsigned opt, uint8_t *mem, uint32_t sz, uint32_t ptr, uint32_t needle, uint32_t len) {
    w2c_ctmap instance = {0};
    instance.w2c_memory.data = mem;
    instance.w2c_memory.size = sz;
    return opt ? w2c_ctmap_f131(&instance,ptr,needle,len) : original_f131(&instance,ptr,needle,len);
}
"""
        source = path / "probe.c"
        source.write_text('#include "ctmap-impl.h"\n' + original + altered + wrapper)
        obj = path / "probe.o"
        subprocess.run(["gcc", "-O1", "-w", "-fexceptions", "-ffunction-sections", "-DWASM_RT_USE_MMAP=0",
                        "-DWASM_RT_USE_STACK_DEPTH_COUNT=0",
                        "-I", str(base), "-I", str(TOOLS), "-c", source, "-o", obj], check=True)
        exe = path / "check-entry"
        subprocess.run(["c++", "-std=c++17", "-O2", "-ffunction-sections", "-Wl,--gc-sections",
                        TOOLS.parent / "diagnostics/check_sparse_memchr_entry.cpp", obj, "-o", exe], check=True)
        subprocess.run([exe], check=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline", type=Path, default=DENSE / "build")
    run(p.parse_args().baseline)
