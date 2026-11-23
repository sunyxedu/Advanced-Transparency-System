"""Certified byte comparison classes at the pinned Go Wasm's single scalar memchr implementation."""

from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from io import BytesIO
import json
from pathlib import Path
from struct import pack, unpack
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_shared_window_genesis import config
from packed_digit_runs import require
from partial_wasm_guard import TOOLS, _run, build_module, replace_once


ROOT = Path("tmp/memchr-policy-2026-11-23")
EXACT = 128
POLICY = "2c76dc5b91c0abd769bca876d224aaf7eb8d675873246787819bdba47bae2423"
WASM_FUNCTION = "55d0ed588c529962a8c8c9505629d271574a301bfe4393fb29a9e44f6361cb77"
C_FUNCTION = "84c66585677e6af913da885f8312b6388ac92041591bf597e5110bc3fe073f94"
SMT = TOOLS.parent / "diagnostics" / "memchr_word.smt2"


def function_body(source):
    a = source.index("u32 w2c_ctmap_f131(")
    b = source.index("\n}\n", a) + 3
    body = source[a:b]
    require(sha256(body.encode()).hexdigest() == C_FUNCTION, "different actual memchr instruction translation")
    return a, b, body


def build(folder=ROOT, *, fresh=True, workers=6):
    folder = Path(folder)
    _, trust, _, wasm, _, _ = config("go")
    raw = wasm.read_bytes()
    require(trust.policy.hex() == POLICY == sha256(raw).hexdigest() and sys.byteorder == "little",
            "unapproved Go mapping program or machine byte order")
    require(sha256(raw[0x15a66:0x15a66 + 254]).hexdigest() == WASM_FUNCTION, "different original Wasm function 131")
    require(subprocess.check_output(["z3", SMT], text=True).strip() == "unsat", "unverified word predicate")
    base = folder / "build"
    if fresh or not (base / "check").is_file():
        build_module(wasm, trust.policy, base, workers)
    standard = json.loads((base / "profile.json").read_text())
    require(standard["policy"] == POLICY and standard["wabt"] == "1.0.34"
            and sha256((base / "check").read_bytes()).hexdigest() == standard["sha256"], "unapproved baseline observer")
    stock = base / "ctmap_1.c"
    source = stock.read_text()
    a, b, body = function_body(source)
    observed = replace_once(body, "  FUNC_PROLOGUE;", "  FUNC_PROLOGUE;\n  ct_compare_enter(var_p1);")
    observed = replace_once(observed, "  FUNC_EPILOGUE;", "  ct_compare_leave();\n  FUNC_EPILOGUE;")
    spec = spec_from_file_location("memchr_native_builder", TOOLS / "build.py")
    builder = module_from_spec(spec)
    spec.loader.exec_module(builder)
    flags = ["-O1", "-w", "-fno-strict-aliasing", "-DWASM_RT_USE_MMAP=0", "-DWASM_RT_USE_STACK_DEPTH_COUNT=0",
             "-DCT_TABLE_CAPACITY=" + str(builder.module_shape(wasm)), "-I", str(base), "-I", str(TOOLS)]
    declarations = "#include <stdint.h>\nvoid ct_compare_enter(uint32_t);\nvoid ct_compare_leave(void);\n"
    with TemporaryDirectory(dir=folder) as d:
        tmp = Path(d)
        shard = tmp / "ctmap-f131.c"
        shard.write_text(declarations + source[:a] + observed + source[b:])
        subprocess.run(["gcc", *flags, "-c", shard, "-o", tmp / "changed.o"], check=True)
        subprocess.run(["gcc", *flags, "-c", TOOLS / "memchr_class_guard.c", "-o", tmp / "guard.o"], check=True)
        others = [base / f"ctmap_{i}.o" for i in range(8) if i != 1]
        binary = tmp / "check"
        subprocess.run(["gcc", *others, tmp / "changed.o", base / "bridge.o", tmp / "guard.o", "-lm", "-o", binary],
                       check=True)
        binary.replace(folder / "check")
    metadata = dict(policy=POLICY, wasm_function=WASM_FUNCTION, c_function=C_FUNCTION, wasm_function_index=131,
                    standard=standard["sha256"], guard=sha256((TOOLS / "memchr_class_guard.c").read_bytes()).hexdigest(),
                    z3=subprocess.check_output(["z3", "--version"], text=True).strip(),
                    sha256=sha256((folder / "check").read_bytes()).hexdigest())
    (folder / "profile.json").write_text(json.dumps(metadata, indent=2) + "\n")
    return folder / "check"


def _header(rows, needles):
    total = sum(map(len, rows))
    require(len(rows) < 1 << 27 and total < 1 << 29 and len(needles) <= 7 and len(set(needles)) == len(needles)
            and all(type(v) is int and 0 <= v <= 255 for v in needles), "unavailable byte-comparison class")
    stream = BytesIO()
    stream.write(pack("<IIB", len(rows), total, len(needles)) + bytes(needles))
    return stream, total


def profile(binary, rows, needles, *, final_state=False):
    data, total = _header(rows, needles)
    for raw in rows:
        data.write(pack("<I", len(raw)) + raw)
    mode = "profile-final" if final_state else "profile"
    labels, extra = _run(binary, data.getvalue(), mode, len(rows), total + 256 * 8)
    masks = []
    at = 0
    for raw in rows:
        masks.append(extra[at:at + len(raw)])
        at += len(raw)
    return labels, masks, unpack("<256Q", extra[total:])


def evaluate(binary, frames, needles, *, final_state=False):
    """Class 128 gives an exact public byte. Any other mask licenses only certified misses at its set bits."""
    rows = [raw for raw, _ in frames]
    data, _ = _header(rows, needles)
    for raw, mask in frames:
        require(type(raw) is bytes and type(mask) is bytes and len(raw) == len(mask), "inconsistent raw class extents")
        data.write(pack("<I", len(raw)) + raw + mask)
    mode = "check-final" if final_state else "check"
    return _run(binary, data.getvalue(), mode, len(frames), 0)[0]


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previously-built-standard", action="store_true")
    a = parser.parse_args()
    print(build(fresh=not a.previously_built_standard))
