"""Independent lookup verifier for the fold-path dictionary, written from the specification.

Shares no code with the Rust prototype.  Reads the JSON written by `foldlog export FILE` and decides,
for every (digest, label, proof), whether to accept and which entries the proof shows.
"""
import hashlib, json, re, sys

P = 2**64 - 2**32 + 1
def sha(*parts): return hashlib.sha256(b"".join(parts)).digest()
def inv(a): return pow(a, P - 2, P)
def root(k):
    w = pow(7, (P - 1) >> 32, P)
    for _ in range(32 - k): w = w * w % P
    return w

class Ext:
    """K = F_p[X]/(X^deg - nr)."""
    def __init__(self, deg):
        self.deg, self.nr = deg, (7 if deg == 2 else 2)
    def zero(self): return [0] * self.deg
    def base(self, x): return [x % P] + [0] * (self.deg - 1)
    def add(self, a, b): return [(x + y) % P for x, y in zip(a, b)]
    def sub(self, a, b): return [(x - y) % P for x, y in zip(a, b)]
    def scal(self, a, s): return [x * s % P for x in a]
    def mul(self, a, b):
        r = [0] * self.deg
        for i, x in enumerate(a):
            for j, y in enumerate(b):
                if i + j < self.deg: r[i + j] = (r[i + j] + x * y) % P
                else: r[i + j - self.deg] = (r[i + j - self.deg] + self.nr * x * y) % P
        return r
    def inv(self, a):
        # a^(|K| - 2)
        e, r, b = P ** self.deg - 2, self.base(1), a
        while e:
            if e & 1: r = self.mul(r, b)
            b = self.mul(b, b); e >>= 1
        return r

def hash_row(vals): return sha(b"\x00", *[v.to_bytes(8, "little") for v in vals])
def node(a, b): return sha(b"\x01", a, b)
def merkle_ok(rt, i, leaf, path, depth):
    if len(path) != depth: return False
    h = leaf
    for s in path:
        h = node(h, s) if i & 1 == 0 else node(s, h)
        i >>= 1
    return i == 0 and h == rt

class Transcript:
    def __init__(self, tag): self.st = sha(b"foldlog/v0", tag)
    def absorb(self, d): self.st = sha(b"\x02", self.st, d)
    def chal(self, deg):
        # uniform over the field: redraw (hash the state again) if a limb is not below p
        while True:
            self.st = sha(b"\x03", self.st)
            out = [int.from_bytes(self.st[8 * d:8 * d + 8], "little") for d in range(deg)]
            if all(v < P for v in out): return out

class Reject(Exception): pass
HEX64 = re.compile(r"[0-9a-f]{64}")
def h32(x):
    """A hash is 64 lower-case hex digits and nothing else (bytes.fromhex alone skips white space)."""
    if type(x) is not str or HEX64.fullmatch(x) is None: raise Reject()
    return bytes.fromhex(x)
def hs(v):
    if type(v) is not list: raise Reject()
    return [h32(x) for x in v]
def felts(v, n=None):
    """Canonical field elements: integers (not booleans or floats) below p."""
    if type(v) is not list or (n is not None and len(v) != n) or any(type(c) is not int or not (0 <= c < P) for c in v): raise Reject()
    return v
def obj(x, keys):
    if type(x) is not dict or set(x.keys()) != set(keys): raise Reject()
    return x

def params_ok(par, with_q=False):
    """Conditions on the parameters that every verifier checks first: rate 2^-rho with rho >= 1, fold arity 2^a with 1 <= a <= 7, at
    least one level and one cell per slot, and the largest evaluation domain (level g - 1) within the field's subgroup of order 2^32."""
    ks = ("rho", "a", "j0", "g", "b", "deg") + (("q",) if with_q else ())
    if type(par) is not dict or any(type(par.get(k)) is not int for k in ks): return False
    rho, a, j0, g, b = par["rho"], par["a"], par["j0"], par["g"], par["b"]
    return (1 <= a <= 7 and 1 <= rho <= 31 and 0 <= j0 <= 31 and 1 <= g <= 32 and 1 <= b <= 256 and par["deg"] in (2, 3)
            and j0 + a * (g - 1) + rho <= 32 and (not with_q or 1 <= par["q"] <= 65536))

def verify(par, K, dg, label, proof):
    """Accept (the entries shown) or reject (None); malformed input of any kind is a reject."""
    try: return verify_checked(par, K, dg, label, proof)
    except (Reject, KeyError, IndexError, TypeError, ValueError, AttributeError, OverflowError, RecursionError): return None

def verify_checked(par, K, dg, label, proof):
    if not params_ok(par, with_q=True): return None                 # the same gate as every other verifier (a lookup does not use q, but a digest belongs to one full parameter set)
    rho, a, j0, G, B = par["rho"], par["a"], par["j0"], par["g"], par["b"]
    J = lambda i: j0 + a * i
    obj(dg, ("epoch", "roots", "pins", "groots", "lpins", "fin")); obj(proof, ("ops", "rows"))
    if type(dg["epoch"]) is not int or not (0 <= dg["epoch"] < P) or type(dg["roots"]) is not list or type(dg["pins"]) is not list: return None   # epoch stamps are field elements
    roots = [h32(r) if r is not None else None for r in dg["roots"]]
    tops = [i for i, r in enumerate(roots) if r is not None]
    if not tops: return None
    top = tops[-1]
    groots = hs(dg["groots"])
    fin = [felts(e, K.deg) for e in dg["fin"]]; pins = [felts(v, K.deg) if v is not None else None for v in dg["pins"]]
    if len(roots) != G or len(pins) != G or len(groots) != top + 1 or len(fin) != 1 << j0: return None
    if groots[0] != bytes(32): return None                       # layer 0 is sent as fin; the unused root has one fixed encoding
    if any((r is None) != (v is None) for r, v in zip(roots, pins)): return None
    # layer pins: one value per chain layer (the one of layer 0 is unused and zero)
    lpins = [felts(e, K.deg) for e in dg["lpins"]]
    if len(lpins) != top + 1 or lpins[0] != K.zero(): return None
    # replay the transcript; a level is absorbed as the hash of its root together with its out-of-domain pin; after the root of chain
    # layer i the point z_i is drawn and the published value y_i absorbed, then alpha_i is drawn
    tr = Transcript(b"chain/lp"); tr.absorb(top.to_bytes(8, "little")); xi, al, zs = {}, {}, {}      # the transcript starts with the index of the top level
    for i in range(top, -1, -1):
        tr.absorb(hash_row([int.from_bytes(roots[i][8 * k:8 * k + 8], "little") for k in range(4)] + pins[i]) if roots[i] is not None else b"\xee" * 32)
        xi[i] = tr.chal(K.deg)
        if i > 0:
            tr.absorb(groots[i]); zs[i] = tr.chal(K.deg); tr.absorb(b"".join(c.to_bytes(8, "little") for c in lpins[i])); al[i] = tr.chal(K.deg)
        else:
            tr.absorb(b"".join(c.to_bytes(8, "little") for e in fin for c in e))
    lab = sha(b"L", label)
    lh = [(lambda v: v - P if v >= P else v)(int.from_bytes(lab[8 * k:8 * k + 8], "little")) for k in range(4)]
    addr = int.from_bytes(lab[:4], "little")
    idx = (addr & ((1 << J(top)) - 1)) << rho
    ops, rows = proof["ops"], proof["rows"]
    if type(ops) is not list or type(rows) is not list or len(ops) != top or len(rows) != top + 1: return None
    h = K.zero(); hits = []
    for n, i in enumerate(range(top, -1, -1)):
        dlog = J(i) + rho; cw = 1 + (G - 1 - i) + 10
        # the row of level i at the current point, and its injection
        if roots[i] is None:
            if rows[n] is not None: return None
            c = K.zero()
        else:
            if rows[n] is None: return None
            row = felts(obj(rows[n], ("row", "path"))["row"], cw * B)
            if not merkle_ok(roots[i], idx, hash_row(row), hs(rows[n]["path"]), dlog): return None
            c, pw = K.zero(), xi[i]
            for v in row:
                c = K.add(c, K.scal(pw, v)); pw = K.mul(pw, xi[i])
            # pin quotient: (sum_k kappa^k row_k - pin) / (x - z0), with the next power of xi; z0 and kappa come from the root alone
            pt = Transcript(b"pin"); pt.absorb(roots[i]); z0 = pt.chal(K.deg); kappa = pt.chal(K.deg)
            u, kp = K.zero(), K.base(1)
            for v in row:
                u = K.add(u, K.scal(kp, v)); kp = K.mul(kp, kappa)
            den = K.sub(K.base(pow(root(dlog), idx, P)), z0)
            if den == K.zero(): return None                      # the pin point lies in the domain: reject
            c = K.add(c, K.mul(K.mul(pw, K.sub(u, pins[i])), K.inv(den)))
            nt = G - 1 - i
            for cell in (row[k * cw:(k + 1) * cw] for k in range(B)):
                if cell[0] != 1 or cell[1 + nt:1 + nt + 4] != lh: continue
                if any(cell[1 + k] != pow(root(J(i + 1 + k)), addr & ((1 << J(i + 1 + k)) - 1), P) for k in range(nt)): continue
                hits.append([cell[1 + nt + 8], i, cell[1 + nt + 4:1 + nt + 8], cell[1 + nt + 9]])
        want = K.add(h, c)
        if i == 0:
            y = pow(root(dlog), idx, P); acc = K.zero()
            for co in reversed(fin): acc = K.add(K.scal(acc, y), co)
            if acc != want: return None
            break
        obj(ops[n], ("coset", "path"))
        if type(ops[n]["coset"]) is not list or len(ops[n]["coset"]) != 1 << a: return None
        coset, path = [felts(e, K.deg) for e in ops[n]["coset"]], hs(ops[n]["path"])
        m = 1 << (dlog - a); r, k = idx % m, idx // m
        if not merkle_ok(groots[i], r, hash_row([v for e in coset for v in e]), path, dlog - a): return None
        if coset[k] != want: return None
        # layer pin: the quotient (g - y_i) / (X - z_i) on the coset {x zeta^k}
        n_c = 1 << a; xr = pow(root(dlog), r, P); zeta = root(a); quo = []
        for kk in range(n_c):
            den = K.sub(K.base(xr * pow(zeta, kk, P) % P), zs[i])
            if den == K.zero(): return None
            quo.append(K.mul(K.sub(coset[kk], lpins[i]), K.inv(den)))
        # fold the coset to the value at x^(2^a)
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
    if any(e == 0 or e > dg["epoch"] for e, _, _, _ in hits): return None   # an entry cannot be stamped after the digest it is read from
    hits.sort(key=lambda x: (x[0], x[3], x[2], x[1]))          # total order on the cell contents: (epoch, seq, value hash, level)
    return [[e, lvl, vh] for e, lvl, vh, _ in hits]

if __name__ == "__main__":
    data = json.load(open(sys.argv[1])); K = Ext(data["deg"]); agree = total = 0
    for run in data["runs"]:
        for case in run["cases"]:
            got = verify(data, K, run["digest"], case["label"].encode(), case["proof"])
            total += 1; agree += got == case["rust_hits"]
            print("mode=%s label=%-6s python=%s rust=%s" % ({0: "honest", 1: "corrupted-row", 2: "non-canonical"}.get(run.get("mode"), run["attacked"]), case["label"],
                  "reject" if got is None else "accept %d hit(s)" % len(got), "reject" if case["rust_hits"] is None else "accept %d hit(s)" % len(case["rust_hits"])))
    print("independent verifier agrees with the Rust verifier on %d of %d proofs" % (agree, total))
