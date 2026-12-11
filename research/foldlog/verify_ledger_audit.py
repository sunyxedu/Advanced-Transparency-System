"""Independent implementation of the auditor of the tag ledger, written from section 8.2 of the write-up.

Per epoch the auditor receives: the sorted tags of the batch (Elias-Fano coded), the roots of the maximal aligned blocks of new log
leaves and, in a flush epoch, the flush proof with the new index digest, the cut and the positions kept pending.  It keeps: the peaks
of the log, the pending triples (tag, position, epoch) with their bucketed table, and the index digest.  It answers with its new digest
or rejects; a rejected message leaves the state unchanged.

It shares no code with the Rust prototype.  The flush proof is checked by verify_audit.py (itself an independent implementation); the
hash helpers come from verify_lookup.py and verify_ledger.py.  Input: the JSON written by `foldlog ledgerauditexport FILE` (epoch
messages of several servers and tampered variants, each with the Rust auditor's answer).  Malformed input of any kind is a reject.
"""
import copy, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from verify_lookup import sha, params_ok
from verify_ledger import params_hash, lnode, DIGEST_KEYS
import verify_audit as VA

class Reject(Exception): pass
def need(c):
    if not c: raise Reject()
HEX = re.compile(r"(?:[0-9a-f]{2})*")
HEX64 = re.compile(r"[0-9a-f]{64}")
def h32(x):
    need(type(x) is str and HEX64.fullmatch(x) is not None); return bytes.fromhex(x)
def u64(x):
    need(type(x) is int and 0 <= x < 1 << 64); return x.to_bytes(8, "little")

def split_bits(n, tb):
    """Number of low bits the encoder stores verbatim for a list of n tags of tb bits: the largest l <= tb with n * 2^(l+1) <= 2^tb."""
    l = 0
    while l < tb and (n << (l + 1)) <= (1 << tb): l += 1
    return l

def ef_decode(b, tb):
    """Elias-Fano: 4 bytes n, 1 byte l, n low parts of l bits, then the high parts in unary (h zeros and a one, cumulative), bits
    least significant first.  One encoding per list: l is the encoder's choice for n, no spare bytes, spare bits zero."""
    need(len(b) >= 5); n = int.from_bytes(b[:4], "little"); l = b[4]
    need(l <= tb and n * (l + 1) <= (len(b) - 5) * 8 and l == split_bits(n, tb))     # every tag takes l low bits and at least one unary bit
    d = b[5:]; nbits = len(d) * 8
    def bit(i):
        need(i < nbits); return (d[i >> 3] >> (i & 7)) & 1
    pos = 0; lows = []
    for _ in range(n):
        v = 0
        for i in range(l): v |= bit(pos) << i; pos += 1
        lows.append(v)
    out = []; h = 0
    for lo in lows:
        while bit(pos) == 0:
            h += 1; pos += 1; need((h << l) >> tb == 0)
        pos += 1; out.append((h << l) | lo)
    need(len(d) == (pos + 7) // 8 and all(bit(i) == 0 for i in range(pos, nbits)))
    need(all(t >> tb == 0 for t in out) and all(out[i] <= out[i + 1] for i in range(len(out) - 1)))
    return out

def blocks(s, n):
    """Maximal aligned blocks (level, index) covering the leaves s .. s + n - 1, left to right."""
    e = s + n; out = []
    while s < e:
        l = 0
        while s % (2 << l) == 0 and s + (2 << l) <= e: l += 1
        out.append((l, s >> l)); s += 1 << l
    return out

def extend(peaks, bl, roots):
    """Append the block roots to the list of perfect subtrees and merge equal neighbours."""
    peaks = list(peaks)
    for (l, _), h in zip(bl, roots):
        peaks.append((l, h))
        while len(peaks) >= 2 and peaks[-2][0] == peaks[-1][0]:
            l2, b = peaks.pop(); _, a = peaks.pop(); peaks.append((l2 + 1, lnode(a, b)))
    return peaks

_EMPTY = {}
def empty_table(logb):
    """All layers (leaves first) of the table whose 2^logb buckets are empty; computed once per table size."""
    if logb not in _EMPTY:
        ls = [[sha(b"\x30", i.to_bytes(4, "little")) for i in range(1 << logb)]]
        while len(ls[-1]) > 1: ls.append([lnode(ls[-1][2 * i], ls[-1][2 * i + 1]) for i in range(len(ls[-1]) // 2)])
        _EMPTY[logb] = ls
    return _EMPTY[logb]

def pending_root(logb, triples):
    """Bucket i (the tags with low bits i) is a hash chain over its triples in the order given; a Merkle tree over the buckets.
    Only the nodes above a non-empty bucket are computed (the rest come from the empty table), so the work after the first call is
    proportional to the number of pending triples, not to the number of buckets."""
    ls = empty_table(logb); nb = 1 << logb; cur = {}
    for t, pos, ep in triples:
        i = t & (nb - 1); cur[i] = sha(b"\x31", cur.get(i, ls[0][i]), u64(t), u64(pos), u64(ep))
    for d in range(logb):
        cur = {j: lnode(cur.get(2 * j, ls[d][2 * j]), cur.get(2 * j + 1, ls[d][2 * j + 1])) for j in {i >> 1 for i in cur}}
    return cur.get(0, ls[logb][0])

class Auditor:
    def __init__(self, par, logb):
        self.par, self.logb = par, logb; self.epoch = 0; self.size = 0; self.peaks = []; self.list = []; self.index = None
    def params_ok(self):
        p = self.par
        return (params_ok(p, with_q=True) and p["b"] >= 2 and all(type(p[k]) is int for k in ("tb", "max_blocks_log")) and 33 <= p["tb"] <= 62 and type(self.logb) is int and 0 <= self.logb <= 24
                and 0 <= p["max_blocks_log"] <= 62)
    def digest(self): return self.digest_of((self.epoch, self.size, self.peaks, self.list, self.index))
    def digest_of(self, st):
        epoch, size, peaks, lst, index = st; par = dict(self.par, logb=self.logb)
        d = {"epoch": epoch, "size": size, "peaks": [[l, h.hex()] for l, h in peaks], "pend_root": pending_root(self.logb, lst).hex(), "ph": params_hash(par).hex(), "index": index}
        assert set(d) == set(DIGEST_KEYS); return d                  # the same digest format as the reader's
    def step(self, m):
        """Process one epoch message; the new digest, or None (reject, state unchanged).  The digest is computed before the state is
        replaced, so a failure while computing it (the pending table has 2^logb buckets) also leaves the state unchanged."""
        try: st = self.checked(m); dg = self.digest_of(st)
        except (Reject, VA.Reject, KeyError, IndexError, TypeError, ValueError, AttributeError, OverflowError, RecursionError): return None
        self.epoch, self.size, self.peaks, self.list, self.index = st
        return dg
    def checked(self, m):
        par = self.par; tb = par["tb"]; need(self.params_ok())
        need(type(m) is dict and set(m.keys()) == {"tags", "roots", "flush", "cut", "kept"})
        need(type(m["tags"]) is str and HEX.fullmatch(m["tags"]) is not None and type(m["roots"]) is list and type(m["kept"]) is list)
        u64(m["cut"]); kept = m["kept"]
        for x in kept: u64(x)
        tags = ef_decode(bytes.fromhex(m["tags"]), tb); n = len(tags); e = self.epoch + 1; cap = 64 << self.logb
        roots = [h32(x) for x in m["roots"]]; bl = blocks(self.size, n); need(len(bl) == len(roots))
        items = [(t, self.size + k, e) for k, t in enumerate(tags)]           # positions by rank in the sorted batch
        if m["flush"] is None:
            need(m["cut"] == 0 and kept == [] and len(self.list) + n <= cap)
            rest = self.list + items; index = self.index
        else:
            f = m["flush"]; need(type(f) is dict and set(f.keys()) == {"t", "digest"}); cut = m["cut"]
            # every pending tag below the cut goes into the index, except the positions the server lists as kept (strictly increasing,
            # below the cut, all pending); tags at or above the cut stay pending
            need(cut != 0 and cut <= self.size + n and all(kept[i] < kept[i + 1] for i in range(len(kept) - 1)) and (not kept or kept[-1] < cut))
            keep = set(kept); ext = []; rest = []; found = 0
            for t, pos, ep in self.list + items:
                if pos >= cut: rest.append((t, pos, ep))
                elif pos in keep: rest.append((t, pos, ep)); found += 1
                else: ext.append([t & 0xFFFFFFFF, t, pos, ep, pos])          # index cell of a tag: (address, tag, position, epoch, position)
            need(found == len(keep) and len(rest) <= cap and len(ext) > 0)    # a flush inserts at least one tag
            need(any(x[2] == cut - 1 for x in ext))                          # one encoding: the cut comes right after the last inserted position
            ipar = {k: par[k] for k in ("deg", "rho", "a", "j0", "g", "q", "b")}
            case = {"kind": "flush", "limbs": 1, "g": par["g"], "old": self.index, "new": f["digest"], "t": f["t"], "ext": ext}
            need(VA.verify_case(ipar, case) is True)
            index = f["digest"]
        return e, self.size + n, extend(self.peaks, bl, roots), rest, index

if __name__ == "__main__":
    data = json.load(open(sys.argv[1])); par = {k: data[k] for k in ("deg", "rho", "a", "j0", "g", "q", "b", "tb", "max_blocks_log")}
    steps = tam = tam_acc = flushes = 0; bad = []
    for run in data["runs"]:
        aud = Auditor(par, run["logb"])
        for s in run["steps"]:
            for c in s["tampered"]:             # each tampered message is judged against the state before the honest one
                msg = c["msg"]
                if msg["flush"] == "same": msg = dict(msg, flush=s["msg"]["flush"])
                a2 = copy.copy(aud); got = a2.step(msg); tam += 1; tam_acc += got is not None
                if got != c["rust"] and len(bad) < 8: bad.append((run["name"], s["rust"]["epoch"], c["what"], got is None, c["rust"] is None))
            got = aud.step(s["msg"]); steps += 1; flushes += s["msg"]["flush"] is not None
            if got != s["rust"] and len(bad) < 8: bad.append((run["name"], s["rust"]["epoch"], "untampered", got is None, s["rust"] is None))
    for b in bad: print("DISAGREE", b)
    print("independent ledger auditor: %d epoch messages (%d with a flush) and %d tampered messages; it reaches the same digest as the Rust auditor, or rejects when it rejects, on %s (%d tampered messages accepted by both, with identical digests)"
          % (steps, flushes, tam, "all of them" if not bad else "NOT all of them", tam_acc))
    sys.exit(0 if not bad else 1)
