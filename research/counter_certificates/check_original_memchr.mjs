/** Exercise the untouched function body in an actual Wasm engine, and audit its complete load/trap trace. */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const moduleBytes = readFileSync(process.argv[2] ?? "tmp/ct-semantic-vm-2026-11-18/sumdb.wasm");
function digest(value) { return createHash("sha256").update(value).digest("hex"); }
assert.equal(digest(moduleBytes), "2c76dc5b91c0abd769bca876d224aaf7eb8d675873246787819bdba47bae2423");
const functionBytes = moduleBytes.subarray(0x15a66, 0x15a66 + 254);
assert.equal(digest(functionBytes), "55d0ed588c529962a8c8c9505629d271574a301bfe4393fb29a9e44f6361cb77");
function integer(value) {
  const bytes = [];
  while (value >= 128) {
    bytes.push((value % 128) + 128);
    value = Math.floor(value / 128);
  }
  return [...bytes, value];
}
function section(id, values) { return [id, ...integer(values.length), ...values]; }
function name(text) { return [text.length, ...Buffer.from(text)]; }

function instantiate(trace) {
  const type = section(1, [2, 0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 1, 0x7f, 1, 0x7f]);
  let imp = [], funcIndex = 0, body = functionBytes;
  if (trace) {
    imp = section(2, [2, ...name("m"), ...name("byte"), 0, 1, ...name("m"), ...name("word"), 0, 1]);
    funcIndex = 2;
    let hex = body.toString("hex");
    // Both substitutions replace exactly one Wasm load instruction including its alignment/offset operands.
    for (const [pattern, replacement, expected] of [["2d0000", "1000", 3], ["280200", "1001", 1]]) {
      const re = new RegExp(pattern, "g");
      assert.equal((hex.match(re) ?? []).length, expected);
      hex = hex.replace(re, replacement);
    }
    body = Buffer.from(hex, "hex");
  }
  const defs = section(3, [1, 0]);
  const memory = section(5, [1, 0, 1]);
  const exports = section(7, [2, ...name("search"), 0, funcIndex, ...name("memory"), 2, 0]);
  const code = section(10, [1, ...integer(body.length), ...body]);
  const binary = new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, ...type, ...imp, ...defs, ...memory, ...exports, ...code]);
  let view;
  const loads = [];
  function load(a, size) {
    const addr = a >>> 0;
    loads.push(2 * addr + (size === 4 ? 1 : 0));
    if (addr + size > view.byteLength) throw new WebAssembly.RuntimeError("out of bounds");
    return size === 4 ? view.getUint32(addr, true) : view.getUint8(addr);
  }
  const instance = new WebAssembly.Instance(new WebAssembly.Module(binary), { m: {
    byte: a => load(a, 1), word: a => load(a, 4)
  } });
  const bytes = new Uint8Array(instance.exports.memory.buffer);
  view = new DataView(bytes.buffer);
  function run(pointer, needle, length) {
    loads.length = 0;
    try {
      return instance.exports.search(pointer, needle, length) >>> 0;
    } catch (err) {
      if (!(err instanceof WebAssembly.RuntimeError)) throw err;
      return "trap";
    }
  }
  return { run, bytes, loads };
}

let seed = 124579;
function random() {
  seed ^= seed << 13;
  seed ^= seed >>> 17;
  seed ^= seed << 5;
  return seed >>> 0;
}
const raw = instantiate(false), logged = instantiate(true), second = instantiate(true);
const n = raw.bytes.length;
let trials = 0, traps = 0, accepted = 0, traced = 0;
for (const needle of [0, 1, 9, 10, 32, 46, 47, 127, 128, 254, 255, 256, 0xffff0001, 0xffffffff]) {
  for (let i = 0; i < n; ++i) {
    let b = random() & 255;
    if (needle <= 255 && random() % 13 === 0) b = needle;
    raw.bytes[i] = logged.bytes[i] = b;
    let other = b;
    if (needle <= 255 && b !== needle) {
      other = random() & 255;
      if (other === needle) other = (other + 1) & 255;
    }
    second.bytes[i] = other;
  }
  const snapshot = digest(raw.bytes), otherSnapshot = digest(second.bytes);
  const fixed = [0, 1, 2, 3, 4, n - 8, n - 3, n - 1, n, n + 1, 0xffffffff];
  for (let k = 0; k < 1800; ++k) {
    const p = k < 11 * 9 ? fixed[k % 11] : random() % (n + 4);
    const length = k < 11 * 9 ? [0, 1, 2, 3, 4, 5, 8, 13, 33][Math.floor(k / 11)] : random() % 72;
    const result = raw.run(p, needle, length);
    assert.equal(logged.run(p, needle, length), result);
    assert.equal(second.run(p, needle, length), result);
    assert.deepEqual(logged.loads, second.loads);
    traced += logged.loads.length;
    let expected = 0;
    for (let j = 0; j < length; ++j) {
      const pos = (p + j) >>> 0;
      if (pos >= n) { expected = "trap"; break; }
      if (raw.bytes[pos] === (needle >>> 0)) { expected = pos; break; }
    }
    assert.equal(result, expected);
    ++trials;
    traps += result === "trap";
    accepted += typeof result === "number" && result > 0;
  }
  for (const p of [n - 2, n, 0xffffffff]) {
    const a = raw.run(p, needle, 0xffffffff);
    assert.equal(logged.run(p, needle, 0xffffffff), a);
    assert.equal(second.run(p, needle, 0xffffffff), a);
    assert.deepEqual(logged.loads, second.loads);
    ++trials;
  }
  assert.equal(digest(logged.bytes), snapshot);
  assert.equal(digest(raw.bytes), snapshot);
  assert.equal(digest(second.bytes), otherSnapshot);
}
console.log(JSON.stringify({ cases: trials, trapped: traps, nonnull_matches: accepted, compared_loads: traced }));
