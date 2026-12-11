"""Independent verifier for lookup proofs of the tag ledger, written from the description in section 8.2 of the write-up.

Shares no code with the Rust prototype (it reuses the field, hash and transcript helpers of verify_lookup.py, which is itself an
independent Python verifier).  Reads the JSON written by `foldlog ledgerexport FILE` and decides, for every (digest, label, range,
proof), whether to accept and which entries the proof shows; then compares with what the Rust verifier answered.
"""
import json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from verify_lookup import P, sha, inv, root, Ext, hash_row, merkle_ok, Transcript, params_ok

class Reject(Exception): pass
U64 = 1 << 64
def u64(x):
    """8-byte little-endian encoding; anything that is not an integer in [0, 2^64) is malformed input."""
    if type(x) is not int or not (0 <= x < U64): raise Reject()
    return x.to_bytes(8, "little")
HEX64 = re.compile(r"[0-9a-f]{64}")
def h32(x):
    """A hash on the wire is exactly 32 bytes, written as 64 lower-case hex digits and nothing else.  (A leaf is hashed as the plain
    concatenation of its fields, so a hash of another length would let a prover move bytes between neighbouring fields without
    changing the leaf hash; bytes.fromhex alone is not a check, it skips white space.)"""
    if type(x) is not str or HEX64.fullmatch(x) is None: raise Reject()
    b = bytes.fromhex(x)
    if len(b) != 32: raise Reject()
    return b
def hs(v):
    if type(v) is not list: raise Reject()
    return [h32(x) for x in v]
def obj(x, keys):
    """A JSON object with exactly these keys: one encoding per proof."""
    if type(x) is not dict or set(x.keys()) != set(keys): raise Reject()
    return x
def felts(v, n=None):
    """A list of canonical field elements (integers, not booleans or floats)."""
    if type(v) is not list or (n is not None and len(v) != n) or any(type(c) is not int or not (0 <= c < P) for c in v): raise Reject()
    return v
def exts(v, deg, n=None):
    if type(v) is not list or (n is not None and len(v) != n): raise Reject()
    return [felts(e, deg) for e in v]
def tag_of(h, tb): return int.from_bytes(h[:8], "little") & ((1 << tb) - 1)
def block_tag(lh, b, tb): return tag_of(lh, tb) if b == 0 else tag_of(sha(b"B", lh, u64(b)), tb)
def seal_tag(lh, b, tb): return block_tag(lh, b, tb) ^ (1 << (tb - 1))
def leaf_hash(lh, vh, epoch, lpos, role):
    if len(lh) != 32 or len(vh) != 32: raise Reject()
    return sha(b"\x20", lh, vh, u64(epoch), u64(lpos), u64(role))
def lnode(a, b): return sha(b"\x21", a, b)
DIGEST_KEYS = ("epoch", "size", "peaks", "pend_root", "ph", "index")     # a ledger digest, for readers and auditors alike
def params_hash(par):
    """Every parameter a digest depends on; limbs = 1, table pins, layer pins and shared query positions are fixed for the ledger;
    the last one is the degree of the extension field."""
    v = [par["rho"], par["a"], par["j0"], par["g"], par["q"], par["b"], par["tb"], par["logb"], par["max_blocks_log"], 1, 1, 1, 1, par["deg"]]
    return sha(b"\x22", *[u64(x) for x in v])                       # a first byte of its own: no other hash input of the protocol starts with 0x22

def log_leaf_ok(size, peaks, i, leaf, path):
    """Leaf i of a log of `size` leaves: the log is a list of perfect trees, one per 1-bit of size, largest first."""
    start, level = 0, None
    for l in range(63, -1, -1):
        if (size >> l) & 1:
            if i < start + (1 << l): level = l; break
            start += 1 << l
    if level is None or len(path) != level: return False
    h, idx = leaf, i
    for s in path:
        h = lnode(h, s) if idx & 1 == 0 else lnode(s, h)
        idx >>= 1
    return any(pl == level and ph == h for pl, ph in peaks)

def bucket_ok(pend_root, logb, tag, bucket, path):
    """Bucket i of the pending table is a hash chain over its triples in the given order, under a Merkle tree over the buckets."""
    if len(path) != logb: return False
    i = tag & ((1 << logb) - 1)
    h = sha(b"\x30", i.to_bytes(4, "little"))
    if type(bucket) is not list: raise Reject()
    for x in bucket:
        if type(x) is not list or len(x) != 3: raise Reject()
        h = sha(b"\x31", h, u64(x[0]), u64(x[1]), u64(x[2]))
    for s in path:
        h = lnode(h, s) if i & 1 == 0 else lnode(s, h)
        i >>= 1
    return h == pend_root

def index_cells(par, K, dg, addr, proof):
    """Exact read of the fold path of `addr` in the index: payloads of all occupied cells whose address components agree with addr."""
    rho, a, j0, G, B = par["rho"], par["a"], par["j0"], par["g"], par["b"]
    J = lambda i: j0 + a * i
    obj(dg, ("epoch", "roots", "pins", "groots", "lpins", "fin")); u64(dg["epoch"])
    if dg["epoch"] >= P: return None                                       # epoch stamps are field elements
    if type(dg["roots"]) is not list or type(dg["pins"]) is not list: raise Reject()
    roots = [h32(r) if r is not None else None for r in dg["roots"]]; pins = [felts(v, K.deg) if v is not None else None for v in dg["pins"]]
    tops = [i for i, r in enumerate(roots) if r is not None]
    if not tops: return None
    top = tops[-1]; groots = hs(dg["groots"]); fin = exts(dg["fin"], K.deg)
    if len(roots) != G or len(pins) != G or len(groots) != top + 1 or len(fin) != 1 << j0 or groots[0] != bytes(32): return None
    if any((r is None) != (v is None) for r, v in zip(roots, pins)): return None
    lpins = exts(dg["lpins"], K.deg)
    if len(lpins) != top + 1 or lpins[0] != K.zero(): return None
    tr = Transcript(b"chain/lp"); tr.absorb(u64(top)); xi, al, zs = {}, {}, {}                        # the transcript starts with the index of the top level
    for i in range(top, -1, -1):
        tr.absorb(hash_row([int.from_bytes(roots[i][8 * k:8 * k + 8], "little") for k in range(4)] + pins[i]) if roots[i] is not None else b"\xee" * 32)
        xi[i] = tr.chal(K.deg)
        if i > 0: tr.absorb(groots[i]); zs[i] = tr.chal(K.deg); tr.absorb(b"".join(u64(c) for c in lpins[i])); al[i] = tr.chal(K.deg)
        else: tr.absorb(b"".join(u64(c) for e in fin for c in e))
    idx = (addr & ((1 << J(top)) - 1)) << rho
    obj(proof, ("ops", "rows")); ops, rows = proof["ops"], proof["rows"]
    if type(ops) is not list or type(rows) is not list or len(ops) != top or len(rows) != top + 1: return None
    h = K.zero(); cells = []
    for n, i in enumerate(range(top, -1, -1)):
        dlog = J(i) + rho; nt = G - 1 - i; cw = 1 + nt + 4
        if roots[i] is None:
            if rows[n] is not None: return None
            c = K.zero()
        else:
            if rows[n] is None: return None
            row = felts(obj(rows[n], ("row", "path"))["row"], cw * B)
            if not merkle_ok(roots[i], idx, hash_row(row), hs(rows[n]["path"]), dlog): return None
            c, pw = K.zero(), xi[i]
            for v in row: c = K.add(c, K.scal(pw, v)); pw = K.mul(pw, xi[i])
            pt = Transcript(b"pin"); pt.absorb(roots[i]); z0 = pt.chal(K.deg); kappa = pt.chal(K.deg)
            u, kp = K.zero(), K.base(1)
            for v in row: u = K.add(u, K.scal(kp, v)); kp = K.mul(kp, kappa)
            den = K.sub(K.base(pow(root(dlog), idx, P)), z0)
            if den == K.zero(): return None                                  # the pin point lies in the domain: reject
            c = K.add(c, K.mul(K.mul(pw, K.sub(u, pins[i])), K.inv(den)))
            for cell in (row[k * cw:(k + 1) * cw] for k in range(B)):
                if cell[0] != 1: continue
                if any(cell[1 + k] != pow(root(J(i + 1 + k)), addr & ((1 << J(i + 1 + k)) - 1), P) for k in range(nt)): continue
                cells.append(cell[1 + nt:])
        want = K.add(h, c)
        if i == 0:
            y = pow(root(dlog), idx, P); acc = K.zero()
            for co in reversed(fin): acc = K.add(K.scal(acc, y), co)
            return cells if acc == want else None
        coset, path = exts(obj(ops[n], ("coset", "path"))["coset"], K.deg, 1 << a), hs(ops[n]["path"])
        m = 1 << (dlog - a); r, k = idx % m, idx // m
        if not merkle_ok(groots[i], r, hash_row([v for e in coset for v in e]), path, dlog - a): return None
        if coset[k] != want: return None
        # layer pin: the quotient (g - y_i) / (X - z_i) on the coset {x zeta^k}
        n_c = 1 << a; xr = pow(root(dlog), r, P); zeta = root(a); quo = []
        for kk in range(n_c):
            den = K.sub(K.base(xr * pow(zeta, kk, P) % P), zs[i])
            if den == K.zero(): return None
            quo.append(K.mul(K.sub(coset[kk], lpins[i]), K.inv(den)))
        zi = inv(zeta); ninv = inv(n_c); xinv = inv(xr)
        def fold(vals):
            t = K.scal(al[i], xinv); tp = K.base(1); acc = K.zero()
            for ii in range(n_c):
                cc = K.zero()
                for kk in range(n_c): cc = K.add(cc, K.scal(vals[kk], pow(zi, ii * kk, P)))
                acc = K.add(acc, K.mul(K.scal(cc, ninv), tp)); tp = K.mul(tp, t)
            return acc
        # the layer and its quotient are folded together: fold(g) + alpha^(2^a) fold((g - y) / (X - z))
        pc = K.base(1)
        for _ in range(n_c): pc = K.mul(pc, al[i])
        h, idx = K.add(fold(coset), K.mul(pc, fold(quo))), r

def read(par, K, dg, label, proof, want_all, since, upto):
    """Accept or reject; malformed input of any kind is a reject."""
    # the walk nests at most three calls per tree level and the tree has at most 2 * 63 levels
    if sys.getrecursionlimit() < 3000: sys.setrecursionlimit(3000)
    try: return read_checked(par, K, dg, label, proof, want_all, since, upto)
    except (Reject, KeyError, IndexError, TypeError, ValueError, AttributeError, OverflowError, RecursionError): return None

def read_checked(par, K, dg, label, proof, want_all, since, upto):
    tb, logb, cl = par["tb"], par["logb"], par["max_blocks_log"]
    if any(type(par[k]) is not int for k in ("rho", "a", "j0", "g", "q", "b", "tb", "logb", "max_blocks_log")): return None
    # the block cap is a power of two, at most 2^62 (block numbers and the roles 2b + 1 stay below 2^64)
    if not (33 <= tb <= 62 and 0 <= logb <= 24 and 0 <= cl <= 62) or not params_ok(par, with_q=True) or par["b"] < 2: return None   # (two cells per slot at least: a block holds up to b - 1 entries)
    cap = 1 << cl
    obj(dg, DIGEST_KEYS)
    if type(want_all) is not bool or type(proof) is not list or type(dg["peaks"]) is not list: return None
    if h32(dg["ph"]) != params_hash(par): return None                       # digest made for other parameters
    u64(dg["epoch"]); u64(dg["size"]); u64(since); u64(upto)
    if upto > dg["epoch"]: return None
    peaks = []
    for x in dg["peaks"]:
        if type(x) is not list or len(x) != 2 or type(x[0]) is not int or not (0 <= x[0] < 64): raise Reject()
        peaks.append((x[0], h32(x[1])))
    # one perfect tree per 1-bit of the log size, largest first: a digest lists exactly these levels
    if [lv for lv, _ in peaks] != [l for l in range(63, -1, -1) if (dg["size"] >> l) & 1]: return None
    pend_root = h32(dg["pend_root"])
    lh = sha(b"L", label); probes = proof; state = {"next": 0, "beta": None, "done": False}; blk = {}; hits = []
    def open_leaf(o, pos):
        obj(o, ("pos", "lh", "vh", "epoch", "lpos", "role", "path")); u64(o["pos"])
        if o["pos"] != pos: raise Reject()
        l2, v2 = h32(o["lh"]), h32(o["vh"])
        if not log_leaf_ok(dg["size"], peaks, pos, leaf_hash(l2, v2, o["epoch"], o["lpos"], o["role"]), hs(o["path"])): raise Reject()
        return l2, v2
    def probe(b):
        """Read block b (one probe of the proof, in the order the reader asks for them) and find its sealing leaf."""
        if b in blk: return blk[b]
        if state["next"] >= len(probes): raise Reject()
        pr = obj(probes[state["next"]], ("index", "bucket", "bpath", "seals", "entries")); state["next"] += 1
        if type(pr["seals"]) is not list or type(pr["entries"]) is not list: raise Reject()
        bt, st = block_tag(lh, b, tb), seal_tag(lh, b, tb)
        if not bucket_ok(pend_root, logb, bt, pr["bucket"], hs(pr["bpath"])): raise Reject()
        listed = [tuple(x) for x in pr["bucket"]]
        if (dg["index"] is None) != (pr["index"] is None): raise Reject()
        if dg["index"] is not None:
            cells = index_cells(par, K, dg["index"], bt & 0xFFFFFFFF, pr["index"])
            if cells is None: raise Reject()
            listed += [(c[0], c[1], c[2]) for c in cells]
        seals = sorted(set((p_, e) for t, p_, e in listed if t == st)); ents = sorted(set((p_, e) for t, p_, e in listed if t == bt), reverse=True)
        if any(p_ >= dg["size"] or e > dg["epoch"] or e == 0 for p_, e in seals + ents): raise Reject()
        seal = None; ns = 0
        if b < cap:                                        # blocks at or above the cap are never sealed
            for pos, ep in seals:                          # the first leaf of this label with the sealing role, epochs up to `upto`
                if ep > upto: continue
                if ns >= len(pr["seals"]): raise Reject()
                o = pr["seals"][ns]; ns += 1; l2, v2 = open_leaf(o, pos)
                if l2 == lh and o["epoch"] == ep and o["lpos"] == pos and o["role"] == 2 * b + 1: seal = (ep, pos, v2); break
        blk[b] = {"seal": seal, "ents": [x for x in ents if x[1] <= upto], "pr": pr, "ns": ns, "ne": 0}
        return blk[b]
    # The search for the first unsealed block is a fixed binary tree: nodes 0, 1, 3, 7, ... (doubling), then bisection.  A leaf b of
    # that tree was the answer during [start, end]: start = the latest sealing epoch among the nodes where its path turns right,
    # end = the earliest among the nodes where it turns left (None = never).  The reader walks the tree, newer side first.
    def leaf(b, start, end):
        if state["beta"] is None: state["beta"] = b       # the first leaf reached is the canonical block
        st_b = probe(b)
        for pos, ep in st_b["ents"]:
            if ep < max(start, since) or (end is not None and ep > end): continue
            if st_b["ne"] >= len(st_b["pr"]["entries"]): raise Reject()
            o = st_b["pr"]["entries"][st_b["ne"]]; st_b["ne"] += 1; l2, v2 = open_leaf(o, pos)
            if l2 == lh and o["epoch"] == ep and o["lpos"] == pos and o["role"] == 2 * b:
                hits.append([pos, ep, v2.hex()])
                if not want_all: state["done"] = True; return
        if b > 0 and blk[b - 1]["seal"] is not None:
            e, pos, v2 = blk[b - 1]["seal"]
            if e == start and e >= since:                  # the entry whose arrival opened block b
                hits.append([pos, e, v2.hex()])
                if not want_all: state["done"] = True
    def turn(e, start, end, right, left):
        """At a node with sealing epoch e (None = unsealed): the newer side (after e) first, then the older side (before e)."""
        if e is None: left(start, end); return
        if end is None or e <= end: right(max(start, e), end)
        if not state["done"] and start <= e: left(start, e if end is None else min(end, e))
    def exp(k, start, end):
        if state["done"] or (end is not None and end < since): return
        g = (1 << k) - 1
        if g >= cap: leaf(cap, start, end); return
        sl = probe(g)["seal"]
        turn(None if sl is None else sl[0], start, end, lambda s, e: exp(k + 1, s, e),
             (lambda s, e: leaf(0, s, e)) if k == 0 else (lambda s, e: bis((1 << (k - 1)) - 1, g, s, e)))
    def bis(lo, hi, start, end):
        if state["done"] or (end is not None and end < since): return
        if hi - lo == 1: leaf(hi, start, end); return
        mid = (lo + hi) // 2; sl = probe(mid)["seal"]
        turn(None if sl is None else sl[0], start, end, lambda s, e: bis(mid, hi, s, e), lambda s, e: bis(lo, mid, s, e))
    exp(0, 0, None)
    # nothing in the proof may be left unused
    if state["next"] != len(probes): return None
    for st_b in blk.values():
        if st_b["ns"] != len(st_b["pr"]["seals"]) or st_b["ne"] != len(st_b["pr"]["entries"]): return None
    return {"hits": hits, "beta": state["beta"]}

if __name__ == "__main__":
    data = json.load(open(sys.argv[1])); K = Ext(data["deg"]); agree = total = acc = 0; bad = []
    for case in data["cases"]:
        got = read(data, K, case["digest"], case["label"].encode(), case["proof"], case["all"], case["since"], case["upto"])
        total += 1; acc += got is not None
        if got == case["rust"]: agree += 1
        elif len(bad) < 5: bad.append((case["label"], case["all"], case["since"], case["upto"], case["what"], got is None, case["rust"] is None))
    for b in bad: print("DISAGREE", b)
    print("independent ledger verifier agrees with the Rust verifier on %d of %d proofs (%d accepted, %d rejected)" % (agree, total, acc, total - acc))
