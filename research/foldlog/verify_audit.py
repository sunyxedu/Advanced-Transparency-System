"""Independent implementation of the auditor of the fold-path dictionary, written from sections 2 and 3.7 of the write-up.

It checks what an auditor checks for one epoch: the merge argument (multiset equality of the occupied cells, with the out-of-domain
pins and the low-degree test) and the audit of the lookup chain (full or suffix, with layer pins), for transitions of the dictionary
(a committed batch table) and for flushes of the tag ledger (the inserted entries are held by the verifier), and skip proofs between
aligned digests (the inclusion mode of the argument; `verify_audit.py spans FILE` reads the output of `foldlog spanexport FILE`).

Layout of a transition, as the write-up describes it: the helper columns of all tables of a merge proof sit under one root and the
quotient columns under another (mixed-size commitments: a node at depth d stands for the positions congruent to its index modulo 2^d,
and the rows of the tables of that size are hashed into it); the merge proof absorbs the final transcript state of the new lookup
chain before its query positions are drawn; the chain audit uses the same positions and takes the rows of the rewritten levels
from the merge proof.

It shares no code with the Rust prototype; field, hash and transcript helpers come from verify_lookup.py, which is itself an
independent Python verifier.  Input: the JSON written by `foldlog auditexport FILE` (honest and damaged cases with the verdicts of
the Rust verifiers).  Any malformed input is a reject.
"""
import json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from verify_lookup import P, sha, inv, root, Ext, hash_row, node, merkle_ok, Transcript, params_ok

ZERO32 = bytes(32)
class Reject(Exception): pass
def need(c):
    if not c: raise Reject()
def u64le(x):
    need(type(x) is int and 0 <= x < 1 << 64); return x.to_bytes(8, "little")
HEX64 = re.compile(r"[0-9a-f]{64}")
def h32(x):
    need(type(x) is str and HEX64.fullmatch(x) is not None); return bytes.fromhex(x)     # exactly 32 bytes, one spelling
def hs(v):
    need(type(v) is list); return [h32(x) for x in v]
def felt(v): need(type(v) is int and 0 <= v < P); return v
def felts(v):
    """A JSON list of canonical field elements (a list, not an object or a string that happens to iterate)."""
    need(type(v) is list); return [felt(x) for x in v]
def obj(x, keys):
    """A JSON object with exactly these keys: a proof has one encoding."""
    need(type(x) is dict and set(x.keys()) == set(keys)); return x
K_DIGEST = ("epoch", "roots", "pins", "groots", "lpins", "fin"); K_TRANS = ("target", "batch_logn", "batch_root", "batch_pin", "merge", "audit")
K_MERGE = ("tabs", "aux_root", "q_root", "groots", "fin", "queries"); K_TAB = ("ev_main", "ev_w", "ev_q", "w0", "mult_root", "mult_pin", "ev_m")
K_QUERY = ("pa", "pq", "ops", "rows"); K_ROW = ("main", "pm", "aux", "q", "mult", "pmu"); K_OP = ("coset", "path"); K_AUDIT = ("start", "full", "paths"); K_PATH = ("ops", "rows"); K_PROW = ("row", "path")
def draw64(tr):
    tr.st = sha(b"\x04", tr.st); return int.from_bytes(tr.st[:8], "little")
def mmcs_ok(rt, idx, depth, inj, path):
    """Path of position idx in a mixed-size commitment; inj(d) = digest of the rows hashed into the node at depth d, or None."""
    if len(path) != depth or idx >> depth: return False
    cur = inj(depth)
    if cur is None: return False
    for n, d in enumerate(range(depth - 1, -1, -1)):
        l, r = (cur, path[n]) if (idx >> d) & 1 == 0 else (path[n], cur)
        h = inj(d); cur = sha(b"\x06", l, r, h) if h is not None else node(l, r)
    return cur == rt

class Ctx:
    """Parameters and arithmetic of one case."""
    def __init__(self, par, limbs, g=None):
        self.rho, self.a, self.j0, self.q, self.b = par["rho"], par["a"], par["j0"], par["q"], par["b"]
        self.g = par["g"] if g is None else g
        self.K = Ext(par["deg"]); self.deg = par["deg"]; self.limbs = limbs; self.pay = 2 * limbs + 2
    def J(self, i): return self.j0 + self.a * i
    def dlog(self, i): return self.J(i) + self.rho
    def m(self, i): return 1 << (self.dlog(i) - self.a)
    def ext(self, e):
        need(type(e) is list and len(e) == self.deg); return [felt(v) for v in e]
    def exts(self, v):
        need(type(v) is list); return [self.ext(e) for e in v]
    def absorb_e(self, tr, v): tr.absorb(b"".join(c.to_bytes(8, "little") for e in v for c in e))
    def pows(self, x, n):
        K = self.K; out = [K.base(1)]
        for _ in range(n - 1): out.append(K.mul(out[-1], x))
        return out
    def kpow(self, x, e):
        K = self.K; r = K.base(1)
        while e:
            if e & 1: r = K.mul(r, x)
            x = K.mul(x, x); e >>= 1
        return r
    def cw(self, kind):
        return 1 + (self.g - 1 - kind[1]) + self.pay if kind[0] == "L" else 1 + self.g + self.pay - 1
    def cls(self, logn):
        need(logn >= self.j0 and (logn - self.j0) % self.a == 0); return (logn - self.j0) // self.a

def kind_tag(kind): return bytes([1 if kind[0] == "L" else 2]) + u64le(kind[1])
def pin_point(C, rt):
    tr = Transcript(b"pin"); tr.absorb(rt); return tr.chal(C.deg), tr.chal(C.deg)
def pin_comb(C, kappa, row):
    K = C.K; acc, kp = K.zero(), K.base(1)
    for v in row: acc = K.add(acc, K.scal(kp, v)); kp = K.mul(kp, kappa)
    return acc

def phi(C, kind, gp, x, cell):
    """Fingerprint of one cell: all g address components, then the payload.  `cell(col)` gives the cell's columns as extension
    elements.  In a level table the components of the levels up to its own are not stored: the one of its own level is the point x
    itself and each lower one is the 2^a-th power of the one above."""
    K = C.K; g, l = C.g, C.limbs; acc = K.zero()
    if kind[0] == "L":
        i = kind[1]; cur = x
        for mm in range(i, -1, -1):
            acc = K.add(acc, K.mul(gp[mm], cur))
            if mm: cur = C.kpow(cur, 1 << C.a)
        for mm in range(i + 1, g): acc = K.add(acc, K.mul(gp[mm], cell(1 + (mm - i - 1))))
        for t in range(C.pay): acc = K.add(acc, K.mul(gp[g + t], cell(1 + (g - 1 - i) + t)))
    else:
        for mm in range(g): acc = K.add(acc, K.mul(gp[mm], cell(1 + mm)))
        for t in range(2 * l): acc = K.add(acc, K.mul(gp[g + t], cell(1 + g + t)))
        acc = K.add(acc, K.scal(gp[g + 2 * l], kind[1] % P))               # the epoch of a batch is a public constant
        acc = K.add(acc, K.mul(gp[g + 2 * l + 1], cell(1 + g + 2 * l)))
    return acc

def constraint(C, kind, gp, theta, lp, x, main, w, mv=None, cs=5):
    """Random combination, over the cells of a slot, of the constraints of one cell.
    Equality mode (mv is None):  occ^2 - occ;  w (theta - fingerprint) - occ.
    Inclusion mode, later tables, mv = (values of the extra columns, s0, K); per cell the extra columns are m (matched by an earlier
    cell), u (new), b_0 .. b_{K-1}:  occ^2 - occ;  w (theta - fingerprint) - m occ;  m^2 - m;  u - occ (1 - m);
    u (sum 2^i b_i - (stamp - s0 - 1));  b_i^2 - b_i.  So an occupied cell is matched, or new with its epoch stamp in (s0, s0 + 2^K]."""
    K = C.K; cw = C.cw(kind); acc = K.zero(); one = K.base(1)
    for c in range(C.b):
        cell = lambda col, c=c: main[c * cw + col]; l = lp[cs * c:cs * (c + 1)]
        occ = cell(0); f = phi(C, kind, gp, x, cell)
        acc = K.add(acc, K.mul(l[0], K.sub(K.mul(occ, occ), occ)))
        if mv is None:
            acc = K.add(acc, K.mul(l[1], K.sub(K.mul(w[c], K.sub(theta, f)), occ)))
        else:
            m, s0, kk = mv; mw = 2 + kk; mm, u = m[c * mw], m[c * mw + 1]; need(kind[0] == "L")
            stamp = cell(1 + (C.g - 1 - kind[1]) + 2 * C.limbs); d = K.zero()            # the epoch column follows the label and value limbs
            for i in range(kk):
                bi = m[c * mw + 2 + i]; d = K.add(d, K.scal(bi, pow(2, i, P))); acc = K.add(acc, K.mul(l[5 + i], K.sub(K.mul(bi, bi), bi)))
            acc = K.add(acc, K.mul(l[1], K.sub(K.mul(w[c], K.sub(theta, f)), K.mul(mm, occ))))
            acc = K.add(acc, K.mul(l[2], K.sub(K.mul(mm, mm), mm)))
            acc = K.add(acc, K.mul(l[3], K.sub(u, K.mul(occ, K.sub(one, mm)))))
            acc = K.add(acc, K.mul(l[4], K.mul(u, K.sub(d, K.sub(stamp, K.base((s0 + 1) % P))))))
    return acc

def ext_hash(C, ext):
    if ext is None: return ZERO32
    parts = [b"\x45", u64le(len(ext))]
    for e in ext:
        need(type(e) is list and len(e) == 3 + 2 * C.limbs and type(e[0]) is int and 0 <= e[0] < 1 << 32)
        parts.append(e[0].to_bytes(4, "little")); parts += [u64le(v) for v in e[1:]]
    return sha(*parts)

def ext_sum(C, gp, theta, ext):
    """Sum over the verifier's own entries of 1 / (theta - fingerprint); an entry is (address, label limbs, value limbs, epoch, seq)."""
    K = C.K; g, l = C.g, C.limbs; total = K.zero()
    for e in ext:
        addr, lv, epoch, seq = e[0], e[1:1 + 2 * l], e[1 + 2 * l], e[2 + 2 * l]
        jt = C.J(g - 1); tw = [0] * g; tw[g - 1] = pow(root(jt), addr & ((1 << jt) - 1), P)
        for mm in range(g - 2, -1, -1): tw[mm] = pow(tw[mm + 1], 1 << C.a, P)
        f = K.zero()
        for mm in range(g): f = K.add(f, K.scal(gp[mm], tw[mm]))
        for t in range(2 * l): f = K.add(f, K.scal(gp[g + t], felt(lv[t])))
        f = K.add(f, K.scal(gp[g + 2 * l], felt(epoch))); f = K.add(f, K.scal(gp[g + 2 * l + 1], felt(seq)))      # every field of an entry is a canonical field element
        d = K.sub(theta, f); need(d != K.zero()); total = K.add(total, K.inv(d))
    return total

def fold(C, vals, alpha, xr):
    """The value at x^(2^a) of the fold of a function given on the coset {x zeta^k}."""
    K = C.K; n = 1 << C.a; zi = inv(root(C.a)); ninv = inv(n); t = K.scal(alpha, inv(xr)); tp = K.base(1); acc = K.zero()
    for i in range(n):
        cc = K.zero()
        for k in range(n): cc = K.add(cc, K.scal(vals[k], pow(zi, i * k, P)))
        acc = K.add(acc, K.mul(K.scal(cc, ninv), tp)); tp = K.mul(tp, t)
    return acc

def verify_path(C, start, idx, check_first, groots, alphas, fin, ops, lp, contrib_at):
    """One fold path from layer `start` down to the final polynomial.  lp = (points, values) of the layer pins, or None."""
    K = C.K; need(type(ops) is list and len(ops) == start and len(fin) == 1 << C.j0)
    h = K.zero(); first = True
    for n, i in enumerate(range(start, 0, -1)):
        coset = C.exts(obj(ops[n], K_OP)["coset"]); path = hs(ops[n]["path"]); m = C.m(i)
        need(len(coset) == 1 << C.a and idx < (m << C.a))
        r, k = idx % m, idx // m
        need(merkle_ok(groots[i], r, hash_row([v for e in coset for v in e]), path, C.dlog(i) - C.a))
        if not first or check_first: need(coset[k] == K.add(h, contrib_at(i, idx)))
        first = False
        xr = pow(root(C.dlog(i)), r, P)
        h = fold(C, coset, alphas[i], xr)
        if lp is not None:
            zs, ys = lp; zeta = root(C.a); quo = []
            for kk in range(1 << C.a):
                den = K.sub(K.base(xr * pow(zeta, kk, P) % P), zs[i]); need(den != K.zero())
                quo.append(K.mul(K.sub(coset[kk], ys[i]), K.inv(den)))
            h = K.add(h, K.mul(C.kpow(alphas[i], 1 << C.a), fold(C, quo, alphas[i], xr)))
        idx = r
    need(start > 0 or check_first)
    y = pow(root(C.dlog(0)), idx, P); acc = K.zero()
    for co in reversed(fin): acc = K.add(K.scal(acc, y), co)
    need(acc == K.add(h, contrib_at(0, idx)))

def merge_prepare(C, pubs, pf, ext, bind, incl=None):
    """Structural checks and the transcript of a proof.  incl is None for the equality argument (transitions, flushes) and (s0, K) for
    the inclusion argument of a skip proof over the epochs (s0, s0 + 2^K].  Returns the challenges and the query draws."""
    K = C.K; g, b, deg = C.g, C.b, C.deg
    tabs, queries = obj(pf, K_MERGE)["tabs"], pf["queries"]
    need(type(tabs) is list and type(queries) is list and len(pubs) > 0 and len(tabs) == len(pubs) and len(queries) == C.q and C.q > 0)
    for tp in tabs: obj(tp, K_TAB)
    for qy in queries:
        need(type(obj(qy, K_QUERY)["rows"]) is list)
        for rs in qy["rows"]:
            need(type(rs) is list)
            for r in rs: obj(r, K_ROW)
    top = max(C.cls(t["logn"]) for t in pubs); need(top < g)
    groots = hs(pf["groots"]); fin = C.exts(pf["fin"]); aux_root, q_root = h32(pf["aux_root"]), h32(pf["q_root"])
    need(len(groots) == top + 1 and groots[0] == ZERO32 and len(fin) == 1 << C.j0)
    T = []; need(incl is None or ext is None); kk = 0 if incl is None else incl[1]; need(type(kk) is int and 0 <= kk <= 40); cs = 5 + kk
    for t, tp in zip(pubs, tabs):
        need(t["pin"] is not None)
        e = dict(ev_main=C.exts(tp["ev_main"]), ev_w=C.exts(tp["ev_w"]), ev_q=C.ext(tp["ev_q"]), w0=C.ext(tp["w0"]), pin=C.ext(t["pin"]))
        need(len(e["ev_main"]) == C.cw(t["kind"]) * b and len(e["ev_w"]) == b)
        # inclusion mode: every later table carries a commitment to its multiplicity columns, with its pin; nobody else does
        want = incl is not None and t["is_out"]; need(not want or t["kind"][0] == "L")
        need((tp["mult_root"] is not None) == want and (tp["mult_pin"] is not None) == want)
        e["mult_root"] = h32(tp["mult_root"]) if want else None; e["mult_pin"] = C.ext(tp["mult_pin"]) if want else None
        e["ev_m"] = C.exts(tp["ev_m"]); need(len(e["ev_m"]) == ((2 + kk) * b if want else 0)); T.append(e)
    # every table with its pin, and the verifier's entries, before the challenges of the multiset argument
    tr = Transcript(b"merge" if incl is None else b"include"); tr.absorb(u64le(0)); tr.absorb(ext_hash(C, ext))
    if incl is not None: tr.absorb(u64le(incl[0])); tr.absorb(u64le(kk))
    for t, e in zip(pubs, T):
        tr.absorb(kind_tag(t["kind"])); tr.absorb(bytes([t["logn"], 1 if t["is_out"] else 0])); tr.absorb(t["root"]); C.absorb_e(tr, [e["pin"]])
        if incl is not None:      # the multiplicity commitments and their pins are bound before gamma and theta
            tr.absorb(e["mult_root"] if e["mult_root"] is not None else ZERO32)
            if e["mult_pin"] is not None: C.absorb_e(tr, [e["mult_pin"]])
    gamma = tr.chal(deg); theta = tr.chal(deg); gp = C.pows(gamma, g + C.pay)
    tr.absorb(aux_root); lam = tr.chal(deg); lp = C.pows(lam, cs * b)
    tr.absorb(q_root); z = tr.chal(deg)
    for e in T:
        C.absorb_e(tr, e["ev_main"]); C.absorb_e(tr, e["ev_w"]); C.absorb_e(tr, e["ev_m"]); C.absorb_e(tr, [e["ev_q"], e["w0"]])
    eta = tr.chal(deg)
    # one sequence of powers of eta for all tables: table n uses eta^off .. eta^(off + len - 1)
    mus, cur = [], K.base(1)
    for t, e in zip(pubs, T):
        ln = 2 * (len(e["ev_main"]) + len(e["ev_m"]) + b + 1) + 3; e["len"] = ln; mus.append(cur); cur = K.mul(cur, C.kpow(eta, ln))
    alphas, xis = {}, {}
    for i in range(top, -1, -1):
        tr.absorb(ZERO32); xis[i] = tr.chal(deg)
        if i > 0: tr.absorb(groots[i]); alphas[i] = tr.chal(deg)
        else: C.absorb_e(tr, fin)
    if bind is not None: tr.absorb(bind)                       # the final transcript state of the new lookup chain
    us = [draw64(tr) for _ in range(C.q)]
    return dict(T=T, top=top, groots=groots, fin=fin, aux_root=aux_root, q_root=q_root, gp=gp, theta=theta, lp=lp, z=z, eta=eta, mus=mus, alphas=alphas, xis=xis, us=us, incl=incl, cs=cs)

def merge_finish(C, pubs, pf, ext, pre):
    """The identities at z, the balance of the multiset sums (cells of the outputs = cells of the inputs, plus the verifier's own
    entries `ext`), and every query."""
    K = C.K; b, deg = C.b, C.deg; T, top, z, eta = pre["T"], pre["top"], pre["z"], pre["eta"]
    bal = K.zero()
    for t, e in zip(pubs, T):
        n = 1 << t["logn"]
        mv = (e["ev_m"], pre["incl"][0], pre["incl"][1]) if e["ev_m"] else None
        cv = constraint(C, t["kind"], pre["gp"], pre["theta"], pre["lp"], z, e["ev_main"], e["ev_w"], mv, pre["cs"])
        need(cv == K.mul(e["ev_q"], K.sub(C.kpow(z, n), K.base(1))))            # the constraints vanish on the slot points
        s = K.scal(e["w0"], n % P); bal = K.add(bal, s) if t["is_out"] else K.sub(bal, s)
    need(bal == (ext_sum(C, pre["gp"], pre["theta"], ext) if ext is not None else K.zero()))
    for qy, u in zip(pf["queries"], pre["us"]):
        idx0 = u & ((1 << C.dlog(top)) - 1); rows = qy["rows"]; need(type(rows) is list and len(rows) == top + 1)
        ah, qh = {}, {}
        def contrib_at(i, idx, rows=rows, ah=ah, qh=qh):
            rs = rows[top - i]; acc = K.zero(); k = 0; depth = C.dlog(i); x = pow(root(depth), idx, P); xe = K.base(x); arow, qrow = [], []
            for n, (t, e) in enumerate(zip(pubs, T)):
                if C.cls(t["logn"]) != i: continue
                need(k < len(rs)); r = rs[k]; k += 1
                main = felts(r["main"]); aux = felts(r["aux"]); qv = felts(r["q"]); mult = felts(r["mult"]); need(type(r["pmu"]) is list)
                need(len(main) == C.cw(t["kind"]) * b and len(aux) == deg * b and len(qv) == deg and len(mult) == len(e["ev_m"]))
                need(merkle_ok(t["root"], idx, hash_row(main), hs(r["pm"]), depth))
                if e["mult_root"] is not None: need(merkle_ok(e["mult_root"], idx, hash_row(mult), hs(r["pmu"]), depth))
                else: need(r["pmu"] == [])
                arow += aux; qrow += qv
                ep = C.pows(eta, e["len"]); kk = len(main) + len(mult) + b + 1
                dz = K.sub(xe, z); need(dz != K.zero()); invz = K.inv(dz)
                z0, kappa = pin_point(C, t["root"]); d0 = K.sub(xe, z0); need(d0 != K.zero())
                # every committed column appears itself and as the quotient (f - f(z)) / (X - z)
                a1, raw, j, wsum = K.zero(), K.zero(), 0, K.zero()
                for v, ev in zip(main + mult, e["ev_main"] + e["ev_m"]):
                    f = K.base(v); a1 = K.add(a1, K.mul(ep[j], K.sub(f, ev))); raw = K.add(raw, K.mul(ep[kk + j], f)); j += 1
                for c in range(b):
                    w = aux[deg * c:deg * c + deg]; wsum = K.add(wsum, w)
                    a1 = K.add(a1, K.mul(ep[j], K.sub(w, e["ev_w"][c]))); raw = K.add(raw, K.mul(ep[kk + j], w)); j += 1
                a1 = K.add(a1, K.mul(ep[j], K.sub(qv, e["ev_q"]))); raw = K.add(raw, K.mul(ep[kk + j], qv))
                out = K.add(K.mul(a1, invz), raw)
                out = K.add(out, K.scal(K.mul(ep[2 * kk], K.sub(wsum, e["w0"])), inv(x)))                      # (W - w0) / X
                out = K.add(out, K.mul(K.mul(ep[2 * kk + 1], K.sub(pin_comb(C, kappa, main), e["pin"])), K.inv(d0)))   # pin quotient
                if e["mult_pin"] is not None:      # the same for the multiplicity columns, at the point derived from their own root
                    zm, km = pin_point(C, e["mult_root"]); dm = K.sub(xe, zm); need(dm != K.zero())
                    out = K.add(out, K.mul(K.mul(ep[2 * kk + 2], K.sub(pin_comb(C, km, mult), e["mult_pin"])), K.inv(dm)))
                acc = K.add(acc, K.mul(pre["mus"][n], out))
            need(k == len(rs))
            if k: ah[i] = hash_row(arow); qh[i] = hash_row(qrow)     # what this size class contributes to the two mixed-size commitments
            return K.mul(pre["xis"][i], acc)
        verify_path(C, top, idx0, True, pre["groots"], pre["alphas"], pre["fin"], qy["ops"], None, contrib_at)
        def cls_at(d): return (d - C.dlog(0)) // C.a if d >= C.dlog(0) and (d - C.dlog(0)) % C.a == 0 and (d - C.dlog(0)) // C.a <= top else None
        need(mmcs_ok(pre["aux_root"], idx0, C.dlog(top), lambda d: ah.get(cls_at(d)), hs(qy["pa"])))
        need(mmcs_ok(pre["q_root"], idx0, C.dlog(top), lambda d: qh.get(cls_at(d)), hs(qy["pq"])))

def merge_out_rows(C, pubs, pf, pre):
    """Per query and level: the opened row of the output table of that level, checked against the table's root at the query's position."""
    top = pre["top"]; out = []
    for qy, u in zip(pf["queries"], pre["us"]):
        rows = qy["rows"]; need(type(rows) is list and len(rows) == top + 1); by = [None] * C.g
        for i in range(top + 1):
            rs = rows[top - i]; k = 0; idx = u & ((1 << C.dlog(i)) - 1)
            for t in pubs:
                if C.cls(t["logn"]) != i: continue
                need(k < len(rs)); r = rs[k]; k += 1
                if not (t["is_out"] and t["kind"] == ("L", i)): continue
                main = felts(r["main"])
                need(len(main) == C.cw(t["kind"]) * C.b and merkle_ok(t["root"], idx, hash_row(main), hs(r["pm"]), C.dlog(i)) and by[i] is None)
                by[i] = main
        out.append(by)
    return out

def parse_digest(C, d):
    need(type(obj(d, K_DIGEST)["epoch"]) is int and 0 <= d["epoch"] < P and type(d["roots"]) is list and type(d["pins"]) is list)   # epoch stamps are field elements
    roots = [h32(r) if r is not None else None for r in d["roots"]]; pins = [C.ext(v) if v is not None else None for v in d["pins"]]
    return dict(epoch=d["epoch"], roots=roots, pins=pins, groots=hs(d["groots"]), lpins=C.exts(d["lpins"]), fin=C.exts(d["fin"]))
def top_of(d):
    tops = [i for i, r in enumerate(d["roots"]) if r is not None]; need(tops); return tops[-1]

def level_bind(C, rt, pin):
    return hash_row([int.from_bytes(rt[8 * k:8 * k + 8], "little") for k in range(4)] + pin) if rt is not None else b"\xee" * 32

def digest_shape(C, d):
    """Structure of a parsed digest: g levels, a top level, one chain root and one layer pin per layer up to the top (the ones of
    layer 0 unused and zero), a final polynomial of 2^j0 coefficients, a pin exactly where there is a table.  Returns the top level.
    Every digest a verifier is given must pass, also the old digest of a transition and both ends of a skip proof."""
    g = C.g; need(len(d["roots"]) == g and len(d["pins"]) == g); top = top_of(d)
    need(len(d["groots"]) == top + 1 and len(d["fin"]) == 1 << C.j0 and d["groots"][0] == ZERO32)
    need(all((r is None) == (v is None) for r, v in zip(d["roots"], d["pins"])))
    need(len(d["lpins"]) == top + 1 and d["lpins"][0] == C.K.zero())
    return top

def chain_replay(C, d):
    """Structural checks on a digest and the transcript of its lookup chain."""
    top = digest_shape(C, d)
    tr = Transcript(b"chain/lp"); tr.absorb(u64le(top)); xis, alphas, zs = {}, {}, {}                 # the transcript starts with the index of the top level
    for i in range(top, -1, -1):
        tr.absorb(level_bind(C, d["roots"][i], d["pins"][i])); xis[i] = tr.chal(C.deg)
        if i > 0:
            tr.absorb(d["groots"][i]); zs[i] = tr.chal(C.deg); C.absorb_e(tr, [d["lpins"][i]]); alphas[i] = tr.chal(C.deg)
        else: C.absorb_e(tr, d["fin"])
    return top, xis, alphas, zs, tr

ST_TRANSITION, ST_FLUSH, ST_SPAN, ST_FULL = 1, 2, 3, 4
def absorb_digest(C, tr, d):
    tr.absorb(u64le(d["epoch"]))
    tr.absorb(u64le(len(d["roots"])))
    for r, v in zip(d["roots"], d["pins"]): tr.absorb(level_bind(C, r, v))
    tr.absorb(u64le(len(d["groots"])))
    for r in d["groots"]: tr.absorb(r)
    tr.absorb(u64le(len(d["lpins"]))); C.absorb_e(tr, d["lpins"])
    tr.absorb(u64le(len(d["fin"]))); C.absorb_e(tr, d["fin"])

def statement(C, kind, old, new, chain_end):
    """The statement of a proof (its kind and the digests it relates, field by field), absorbed before the query positions of the
    proof are drawn: a proof is accepted for one pair of digests only, also in the fields that its checks do not read.  The digests
    must have passed digest_shape."""
    tr = Transcript(b"statement"); tr.absorb(bytes([kind, old is not None, chain_end is not None]))
    if old is not None: absorb_digest(C, tr, old)
    absorb_digest(C, tr, new)
    if chain_end is not None: tr.absorb(chain_end)
    return tr.st

def verify_chain_audit(C, old, new, t, rp, us, given):
    """us: the query draws of the merge proof of the same transition; given[k][i]: the row of level i that the proof opened for query k."""
    K = C.K; top, xis, alphas, zs, _ = rp; a = obj(t["audit"], K_AUDIT); paths = a["paths"]; start, full = a["start"], a["full"]
    need(type(start) is int and type(full) is bool and type(paths) is list and len(paths) == C.q and 0 <= start <= top)
    need(start == top if full else start == t["target"] + 1)       # a suffix audit starts just above the target: one encoding
    if not full:      # the layers that are not tested again are the old ones, with the same pins
        need(old is not None and top_of(old) == top and len(old["lpins"]) == top + 1)
        need(all(old["groots"][i] == new["groots"][i] and old["lpins"][i] == new["lpins"][i] for i in range(start, top + 1)))
    dom = 1 << C.dlog(top) if full else C.m(start)
    for k, path in enumerate(paths):
        idx = us[k] & (dom - 1); rows = obj(path, K_PATH)["rows"]; g = given[k]; u = us[k]
        need(type(rows) is list and len(rows) == start + 1 and (full or rows[0] is None))
        def contrib(i, ix, rows=rows, g=g, u=u):
            rt, rw, gv = new["roots"][i], rows[start - i], g[i]
            if rt is None: need(rw is None and gv is None); return K.zero()
            if gv is not None:      # opened by the merge proof at the position u mod |D_i|: the path must pass through it and not repeat the row
                need(rw is None and ix == u & ((1 << C.dlog(i)) - 1)); row = gv; need(len(row) == C.cw(("L", i)) * C.b)
            else:
                need(rw is not None); row = felts(obj(rw, K_PROW)["row"])
                need(len(row) == C.cw(("L", i)) * C.b and merkle_ok(rt, ix, hash_row(row), hs(rw["path"]), C.dlog(i)))
            acc, pw = K.zero(), xis[i]
            for v in row: acc = K.add(acc, K.scal(pw, v)); pw = K.mul(pw, xis[i])
            z0, kappa = pin_point(C, rt); d0 = K.sub(K.base(pow(root(C.dlog(i)), ix, P)), z0); need(d0 != K.zero())
            return K.add(acc, K.mul(K.mul(pw, K.sub(pin_comb(C, kappa, row), new["pins"][i])), K.inv(d0)))
        verify_path(C, start, idx, full, new["groots"], alphas, new["fin"], path["ops"], (zs, new["lpins"]), contrib)

def verify_span(par, limbs, old_j, new_j, span):
    """Skip proof from an earlier digest (epoch s) to a later one (epoch s + 2^K), aligned: the tables above level t are the same;
    every occupied cell of the earlier tables at levels <= t occurs among the occupied cells of the later tables at levels <= t; every
    other occupied cell of the later tables has its epoch stamp in (s, s + 2^K]."""
    try:
        need(params_ok(par, with_q=True) and type(limbs) is int and limbs in (1, 4))
        C = Ctx(par, limbs); g = C.g
        old, new = parse_digest(C, old_j), parse_digest(C, new_j); t = obj(span, ("t", "proof"))["t"]
        digest_shape(C, old); digest_shape(C, new)
        need(type(t) is int and 0 <= t < g and new["epoch"] > old["epoch"])
        ln = new["epoch"] - old["epoch"]; need(ln & (ln - 1) == 0 and old["epoch"] % ln == 0); kk = ln.bit_length() - 1
        need(all(old["roots"][i] == new["roots"][i] and old["pins"][i] == new["pins"][i] for i in range(t + 1, g)))
        need(not (t > 0 and old["roots"][t] == new["roots"][t] and old["pins"][t] == new["pins"][t]))     # one encoding: t is the highest level that differs
        ins = [dict(kind=("L", i), logn=C.J(i), root=old["roots"][i], is_out=False, pin=old["pins"][i]) for i in range(t + 1) if old["roots"][i] is not None]
        outs = [dict(kind=("L", i), logn=C.J(i), root=new["roots"][i], is_out=True, pin=new["pins"][i]) for i in range(t + 1) if new["roots"][i] is not None]
        if not outs: return len(ins) == 0 and span["proof"] is None        # nothing at or below t in the later digest
        need(span["proof"] is not None)
        pre = merge_prepare(C, ins + outs, span["proof"], None, statement(C, ST_SPAN, old, new, None), incl=(old["epoch"], kk))
        merge_finish(C, ins + outs, span["proof"], None, pre); return True
    except BAD: return False

def verify_full_audit(par, limbs, digest_j, audit):
    """q full fold paths on the lookup chain of one digest, at positions drawn from the chain's own transcript (what a party that
    skipped epochs checks before it reads from the digest)."""
    try:
        need(params_ok(par, with_q=True) and type(limbs) is int and limbs in (1, 4))
        C = Ctx(par, limbs)
        d = parse_digest(C, digest_j); rp = chain_replay(C, d); end = rp[4]; need(obj(audit, K_AUDIT)["full"] is True)
        end.absorb(statement(C, ST_FULL, None, d, None))               # the positions depend on every field of the digest, the epoch included
        us = [draw64(end) for _ in range(C.q)]
        verify_chain_audit(C, None, d, {"audit": audit, "target": 0}, rp, us, [[None] * C.g for _ in range(C.q)]); return True
    except BAD: return False

def level_pubs(C, old, new, target):
    """Tables of the multiset argument among the levels: untouched levels must be unchanged; the others are inputs (old) and outputs (new)."""
    g = C.g; need(len(new["pins"]) == g and (old is None or (len(old["pins"]) == g and len(old["roots"]) == g))); pubs = []
    for i in range(g):
        o = old["roots"][i] if old else None; op = old["pins"][i] if old else None
        if i > target: need(o == new["roots"][i] and op == new["pins"][i]); continue
        if o is not None: pubs.append(dict(kind=("L", i), logn=C.J(i), root=o, is_out=False, pin=op))
        if new["roots"][i] is not None: pubs.append(dict(kind=("L", i), logn=C.J(i), root=new["roots"][i], is_out=True, pin=new["pins"][i]))
    return pubs

BAD = (Reject, KeyError, IndexError, TypeError, ValueError, AttributeError, OverflowError, RecursionError)
def run(fn):
    try: fn(); return True
    except BAD: return False

def verify_case(par, case):
    """(merge accepted, chain audit accepted) for a transition; one verdict for a flush."""
    kind = case.get("kind") if type(case) is dict else None; rej = (False, False) if kind == "transition" else False
    try:
        need(kind in ("transition", "flush") and type(case.get("limbs")) is int and case["limbs"] in (1, 4))
        need(params_ok(dict(par, g=case.get("g", par.get("g"))), with_q=True))
        C = Ctx(par, case["limbs"], case.get("g")); t = case["t"]
        obj(t, K_TRANS)
        old = parse_digest(C, case["old"]) if case["old"] is not None else None; new = parse_digest(C, case["new"])
        g = C.g; target = t["target"]; oe = old["epoch"] if old else 0
        need(new["epoch"] == oe + 1 and type(target) is int and 0 <= target < g)
        for d in ([new] if old is None else [new, old]): digest_shape(C, d)      # both digests well formed, before anything indexes into them
        # one encoding per transition: the target is the highest level whose (root, pin) changes, or 0 if nothing changes (an epoch
        # without updates); a dictionary always has at least one table
        o_r, o_p = (old["roots"][target], old["pins"][target]) if old else (None, None)
        need(target == 0 or o_r != new["roots"][target] or o_p != new["pins"][target])
        batch_pin = C.ext(t["batch_pin"]); batch_root = h32(t["batch_root"]); bl = t["batch_logn"]; need(type(bl) is int)
        if kind == "transition":
            need(bl >= C.j0 and (bl - C.j0) % C.a == 0 and bl <= C.J(g - 1))
            pubs = [dict(kind=("B", new["epoch"]), logn=bl, root=batch_root, is_out=False, pin=batch_pin)] + level_pubs(C, old, new, target); ext = None; need(case.get("ext") is None)
        else:
            ext = case["ext"]; need(type(ext) is list and len(ext) > 0 and bl == 0 and batch_root == ZERO32 and batch_pin == C.K.zero())
            pubs = level_pubs(C, old, new, target)
        need(len(pubs) > 0)
        rp = chain_replay(C, new)                                      # structural checks on the new digest, transcript of its chain
        pre = merge_prepare(C, pubs, t["merge"], ext, statement(C, ST_TRANSITION if kind == "transition" else ST_FLUSH, old, new, rp[4].st))
    except BAD:
        return rej
    m = run(lambda: merge_finish(C, pubs, t["merge"], ext, pre))
    try: given = merge_out_rows(C, pubs, t["merge"], pre)
    except BAD: given = None
    c = given is not None and run(lambda: verify_chain_audit(C, old, new, t, rp, pre["us"], given))
    return (m, c) if kind == "transition" else (m and c)

if __name__ == "__main__" and sys.argv[1] == "spans":
    data = json.load(open(sys.argv[2])); agree = acc = 0; bad = []
    for case in data["cases"]:
        got = verify_span(data, data["limbs"], case["old"], case["new"], case["span"]); agree += got == case["rust"]; acc += got
        if got != case["rust"] and len(bad) < 8: bad.append((case["what"], got, case["rust"]))
    for x in bad: print("DISAGREE", x)
    fa = [(verify_full_audit(data, data["limbs"], c["digest"], c["audit"]), c["rust"], c["what"]) for c in data["audits"]]
    for got, rust, what in fa:
        if got != rust: print("DISAGREE full audit", what, got, rust)
    print("independent verifier of full chain audits agrees with the Rust verifier on %d of %d (%d accepted, %d rejected)" % (sum(g == r for g, r, _ in fa), len(fa), sum(g for g, _, _ in fa), sum(not g for g, _, _ in fa)))
    if any(g != r for g, r, _ in fa) or any(g and w != "intact" for g, _, w in fa): sys.exit(1)
    intact = sum(1 for c in data["cases"] if c["what"] == "intact")
    print("independent verifier of skip proofs agrees with the Rust verifier on %d of %d (%d accepted: the %d intact ones%s; %d rejected)" % (agree, len(data["cases"]), acc, intact, "" if acc == intact else " AND OTHERS", len(data["cases"]) - acc))
    sys.exit(0 if agree == len(data["cases"]) and acc == intact else 1)
elif __name__ == "__main__":
    data = json.load(open(sys.argv[1])); agree = total = acc = verdict_agree = intact = other = 0; bad = []
    for case in data["cases"]:
        got = verify_case(data, case); rust = tuple(case["rust"]) if case["kind"] == "transition" else case["rust"]
        ok_py = got == (True, True) if case["kind"] == "transition" else got; ok_rs = rust == (True, True) if case["kind"] == "transition" else rust
        total += 1; acc += ok_py; agree += got == rust; verdict_agree += ok_py == ok_rs
        if ok_py != ok_rs and len(bad) < 8: bad.append((case["kind"], case["what"], got, rust))
        if ok_py:
            # no damage may be accepted: the statement of a proof covers every field of both digests, also those that the checks
            # of a transition do not read (chain fields of the old digest below the first audited layer, its final polynomial)
            if case["what"] == "intact": intact += 1
            else: other += 1; print("ACCEPTED DAMAGE", case["kind"], case["what"])
    for x in bad: print("DISAGREE", x)
    print("independent auditor agrees with the Rust verifiers on accept/reject for %d of %d transitions and flushes (%d accepted, %d rejected); the two partial verdicts (merge, chain audit) also agree for %d" % (verdict_agree, total, acc, total - acc, agree))
    print("accepted cases: %d intact, %d damaged (must be 0: a proof is bound to every field of both digests)" % (intact, other))
    sys.exit(0 if verdict_agree == total and agree == total and other == 0 else 1)
