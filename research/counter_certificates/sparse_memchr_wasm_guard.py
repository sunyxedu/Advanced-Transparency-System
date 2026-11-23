"""Skip certified inequality runs without materializing their bytes in the original Go Wasm memory."""

from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from io import BytesIO
from itertools import groupby
import json
from pathlib import Path
from struct import pack, unpack
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_shared_window_genesis import config
from memchr_wasm_guard import C_FUNCTION, EXACT, POLICY, SMT, WASM_FUNCTION, function_body
from packed_digit_runs import require
from partial_wasm_guard import TOOLS, _run, build_module, replace_once


ROOT = Path("tmp/sparse-memchr-policy-2026-11-23")
STATS = ("memchr_calls", "known_bytes_offered_to_memchr", "skipped_bytes", "skipped_intervals", "fallback_loads",
         "bulk_visible_bytes_copied", "bulk_hidden_bytes_skipped", "input_literal_bytes_copied",
         "input_hidden_bytes_not_copied", "peak_shadow_intervals")


def build(folder=ROOT, *, baseline=None, workers=6):
    folder = Path(folder)
    folder.mkdir(exist_ok=True, parents=True)
    _, trust, _, wasm, _, _ = config("go")
    raw = wasm.read_bytes()
    require(sys.byteorder == "little" and sha256(raw).hexdigest() == trust.policy.hex() == POLICY
            and sha256(raw[0x15a66:0x15a66 + 254]).hexdigest() == WASM_FUNCTION, "wrong original Go memchr")
    require(subprocess.check_output(["z3", SMT], text=True).strip() == "unsat", "unverified original word predicate")
    base = Path(baseline) if baseline is not None else folder / "standard"
    if baseline is None:
        build_module(wasm, trust.policy, base, workers)
    stock = json.loads((base / "profile.json").read_bytes())
    require(stock["policy"] == POLICY and stock["wabt"] == "1.0.34"
            and sha256((base / "check").read_bytes()).hexdigest() == stock["sha256"], "incorrect installed base")
    source = (base / "ctmap_1.c").read_text()
    a, b, body = function_body(source)
    fast = """  FUNC_PROLOGUE;
  const u32 checked_needle = var_p1;
  if (checked_needle <= 255u && (u64)var_p0 <= instance->w2c_memory.size &&
      (u64)var_p2 <= instance->w2c_memory.size - var_p0) {
    u32 result = ct_fast_match(instance->w2c_memory.data, var_p0, var_p2, checked_needle);
    FUNC_EPILOGUE;
    return result;
  }"""
    wrapped = replace_once(body, "  FUNC_PROLOGUE;", fast)
    for load, wrapper, count in [("i32_load8_u", "ct_licensed_byte", 3), ("i32_load", "ct_licensed_word", 1)]:
        text = load + "(&instance->w2c_memory, (u64)(var_i0))"
        require(wrapped.count(text) == count, "unexpected original fallback load")
        wrapped = wrapped.replace(text, wrapper + "(&instance->w2c_memory, (u64)(var_i0), checked_needle)")
    helpers = """
extern uint32_t ct_fast_match(const uint8_t*, uint32_t, uint32_t, uint32_t);
extern uint32_t ct_sparse_fallback(const uint8_t*, uint64_t, uint32_t, uint32_t);
static u32 ct_licensed_byte(wasm_rt_memory_t *mem, u64 a, u32 needle) {
  MEMCHECK(mem, a, u8);
  return ct_sparse_fallback(mem->data, a, 1, needle);
}
static u32 ct_licensed_word(wasm_rt_memory_t *mem, u64 a, u32 needle) {
  MEMCHECK(mem, a, u32);
  return ct_sparse_fallback(mem->data, a, 4, needle);
}
"""
    (folder / "audited-function.inc").write_text(helpers + wrapped)
    spec = spec_from_file_location("sparse_cmp_map_build", TOOLS / "build.py")
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    flags = ["-O1", "-w", "-fno-strict-aliasing", "-DWASM_RT_USE_MMAP=0", "-DWASM_RT_USE_STACK_DEPTH_COUNT=0",
             "-DCT_TABLE_CAPACITY=" + str(module.module_shape(wasm)), "-I", str(base), "-I", str(TOOLS)]
    with TemporaryDirectory(dir=folder) as tmp:
        path = Path(tmp)
        shard = path / "sparse.c"
        shard.write_text(source[:a] + helpers + wrapped + source[b:])
        subprocess.run(["gcc", *flags, "-c", shard, "-o", path / "shard.o"], check=True)
        subprocess.run(["c++", "-O2", "-std=c++17", "-Wall", "-Wextra", "-c", TOOLS / "sparse_memchr_driver.cpp",
                        "-o", path / "driver.o"], check=True)
        others = [base / f"ctmap_{i}.o" for i in range(8) if i != 1]
        target = path / "check"
        subprocess.run(["c++", *others, path / "shard.o", base / "bridge.o", path / "driver.o", "-lm",
                        "-o", target], check=True)
        target.replace(folder / "check")
    record = dict(policy=POLICY, function=131, wasm_function=WASM_FUNCTION, c_function=C_FUNCTION,
                  sha256=sha256((folder / "check").read_bytes()).hexdigest(), original_guard=stock["sha256"],
                  driver=sha256((TOOLS / "sparse_memchr_driver.cpp").read_bytes()).hexdigest(),
                  shadow=sha256((TOOLS / "sparse_memchr_shadow.hpp").read_bytes()).hexdigest())
    (folder / "profile.json").write_text(json.dumps(record, indent=2) + "\n")
    return folder / "check"


def frame_from_ranges(n, visible, hidden):
    """Translate already authenticated literal chunks and labeled unavailable ranges; no dense mask."""
    values = [(i, EXACT, data) for i, data in visible] + [(i, mask, length) for i, length, mask in hidden]
    offsets = sorted(values, key=lambda r: r[0])
    pieces = []
    at = 0
    for start, mask, value in offsets:
        require(start == at and type(mask) is int and 0 <= mask <= EXACT, "uncovered or repeated source class")
        if mask == EXACT:
            require(type(value) is bytes and value, "empty or untyped literal")
            at += len(value)
        else:
            require(type(value) is int and value > 0, "empty or untyped class run")
            at += value
        pieces.append((mask, value))
    require(at == n, "incomplete source extent")
    return n, pieces


def from_classes(rows, masks):
    result = []
    for row, marked in zip(rows, masks, strict=True):
        require(len(row) == len(marked), "inconsistent dense source row")
        at, groups = 0, []
        for mask, run in groupby(marked):
            n = sum(1 for _ in run)
            groups.append((mask, row[at:at + n] if mask == EXACT else n))
            at += n
        result.append((len(row), groups))
    return result


def evaluate(binary, frames, needles, *, final_state=False, statistics=False):
    require(len(needles) <= 7 and len(set(needles)) == len(needles)
            and all(type(x) is int and 0 <= x <= 255 for x in needles), "invalid exclusion set")
    total = sum(n for n, _ in frames)
    require(len(frames) < 1 << 27 and total < 1 << 29, "oversized sparse source")
    tape = BytesIO()
    tape.write(pack("<IIB", len(frames), total, len(needles)) + bytes(needles))
    for n, groups in frames:
        require(type(n) is int and 0 <= n <= (4 << 20) - 12 and len(groups) <= n, "bad source class extent")
        tape.write(pack("<II", n, len(groups)))
        used = 0
        for mask, value in groups:
            if mask == EXACT:
                require(type(value) is bytes and value, "absent sparse literal")
                width = len(value)
            else:
                require(type(mask) is int and 0 <= mask < 1 << len(needles) and type(value) is int and value > 0,
                        "invalid sparse exclusion run")
                width = value
            require(width <= n - used, "overlong sparse raw row")
            tape.write(pack("<BI", mask, width))
            if mask == EXACT:
                tape.write(value)
            used += width
        require(used == n, "missing original data extent")
    labels, trailing = _run(binary, tape.getvalue(), "check-final" if final_state else "check", len(frames), 8 * len(STATS))
    return (labels, dict(zip(STATS, unpack("<" + "Q" * len(STATS), trailing)))) if statistics else labels


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline", type=Path)
    print(build(baseline=p.parse_args().baseline))
