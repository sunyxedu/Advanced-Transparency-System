"""Real-SHA-256 prototype of auditor-free trie forests on the binary chronological skeleton.

Policies decide which dyadic nodes carry a key index (a bucket trie over the node's entries):
  all   : every internal node            (Merkle^2 as published)
  left  : only left children             (right children are never in any digest)
  quad  : even levels, except the last quarter of each 4-group (lazy 4-way merging)
A chronological node hash is H(level, idx, H(left, right), index_root or zeros).
Lookup of a key at size t: for every peak, for every indexed block covering it,
one trie path + bucket, authenticated against the peak root.
An owner checks its entry in every indexed node that ever contains it.
"""
import hashlib, random, json, sys

Z = bytes(32)
def H(*p):
    return hashlib.sha256(b"".join(p)).digest()
def u8(x): return x.to_bytes(8, "big")

class Entry:
    __slots__ = ("pos", "kh", "vh", "enc")
    def __init__(self, pos, kh, vh):
        self.pos, self.kh, self.vh = pos, kh, vh
        self.enc = u8(pos) + kh + vh                      # 72 bytes

def pre(kh, d):
    return int.from_bytes(kh[:8], "big") >> (64 - d) if d else 0

def indexed(policy, level, idx):
    if level == 0:
        return False
    if policy == "all":
        return True
    if policy == "left":
        return idx % 2 == 0
    if policy == "quad":
        return level % 2 == 0 and idx % 4 != 3
    raise ValueError(policy)

class Index:
    def __init__(self, entries, level, omit=None):
        d = self.d = level
        self.buckets = [[] for _ in range(1 << d)]
        for e in entries:
            if e.pos != omit:
                self.buckets[pre(e.kh, d)].append(e)
        lay = []
        for p, b in enumerate(self.buckets):
            b.sort(key=lambda e: (e.kh, e.pos))
            lay.append(H(b"\x00", bytes([d]), u8(p), *[e.enc for e in b]))
        self.layers = [lay]
        for depth in range(d - 1, -1, -1):
            prev = self.layers[-1]
            self.layers.append([H(b"\x01", bytes([depth]), u8(i), prev[2 * i], prev[2 * i + 1]) for i in range(1 << depth)])
        self.layers.reverse()
        self.root = self.layers[0][0]
        self.nodes = (2 << d) - 1
    def prove(self, kh):
        p = pre(kh, self.d)
        sibs, q = [], p
        for depth in range(self.d, 0, -1):
            sibs.append(self.layers[depth][q ^ 1])
            q >>= 1
        return (list(self.buckets[p]), sibs)

def index_verify(kh, d, lo, hi, proof):
    """Returns (root, entries with this key) or raises."""
    bucket, sibs = proof
    p = pre(kh, d)
    if len(sibs) != d:
        raise ValueError("path length")
    last = None
    for e in bucket:
        if not (lo <= e.pos < hi) or pre(e.kh, d) != p:
            raise ValueError("foreign entry in bucket")
        if last is not None and (e.kh, e.pos) <= last:
            raise ValueError("bucket order")
        last = (e.kh, e.pos)
    h = H(b"\x00", bytes([d]), u8(p), *[e.enc for e in bucket])
    q = p
    for depth in range(d, 0, -1):
        s = sibs[d - depth]
        h = H(b"\x01", bytes([depth - 1]), u8(q >> 1), *((h, s) if q & 1 == 0 else (s, h)))
        q >>= 1
    return h, [e for e in bucket if e.kh == kh]

def proof_bytes(proof):
    bucket, sibs = proof
    return 72 * len(bucket) + 32 * len(sibs)

class Forest:
    def __init__(self, policy, entries, attack=None):
        """attack=(level, idx, pos): build that node's index without entry pos."""
        self.policy, self.E, self.n = policy, entries, len(entries)
        self.node, self.ch, self.idx = {}, {}, {}
        self.index_nodes = 0
        h = self.h = (self.n - 1).bit_length()
        for i, e in enumerate(entries):
            self.node[(0, i)] = H(b"\x10", e.enc)
        for level in range(1, h + 1):
            for i in range(self.n >> level):
                c = self.ch[(level, i)] = H(b"\x12", self.node[(level - 1, 2 * i)], self.node[(level - 1, 2 * i + 1)])
                r = Z
                if indexed(policy, level, i):
                    om = attack[2] if attack and attack[:2] == (level, i) else None
                    ix = self.idx[(level, i)] = Index(entries[i << level:(i + 1) << level], level, om)
                    self.index_nodes += ix.nodes
                    r = ix.root
                self.node[(level, i)] = H(b"\x11", bytes([level]), u8(i), c, r)
    def peaks(self, t):
        out, lvl = [], 0
        while (1 << lvl) <= t:
            if t >> lvl & 1:
                out.append((lvl, (t >> lvl) - 1))
            lvl += 1
        return out[::-1]
    def blocks(self, level, i):
        if level == 0 or indexed(self.policy, level, i):
            return [(level, i)]
        return self.blocks(level - 1, 2 * i) + self.blocks(level - 1, 2 * i + 1)
    def digest(self, t):
        return [self.node[p] for p in self.peaks(t)]
    def lookup(self, kh, t):
        """Proof: per peak a nested structure mirroring blocks()."""
        def sub(level, i):
            if level == 0:
                return ("leaf", self.E[i])
            if indexed(self.policy, level, i):
                return ("idx", self.ch[(level, i)], self.idx[(level, i)].prove(kh))
            return ("pair", sub(level - 1, 2 * i), sub(level - 1, 2 * i + 1))
        return [sub(*p) for p in self.peaks(t)]

def verify_lookup(policy, kh, t, digest, proof):
    """Returns the entries for kh, or raises. Uses only public data."""
    peaks, lvl = [], 0
    while (1 << lvl) <= t:
        if t >> lvl & 1:
            peaks.append((lvl, (t >> lvl) - 1))
        lvl += 1
    peaks.reverse()
    if len(peaks) != len(proof) or len(peaks) != len(digest):
        raise ValueError("peak count")
    found = []
    def sub(level, i, pr):
        if level == 0:
            if pr[0] != "leaf" or pr[1].pos != i:
                raise ValueError("leaf")
            if pr[1].kh == kh:
                found.append(pr[1])
            return H(b"\x10", pr[1].enc)
        if indexed(policy, level, i):
            if pr[0] != "idx":
                raise ValueError("shape")
            r, es = index_verify(kh, level, i << level, (i + 1) << level, pr[2])
            found.extend(es)
            return H(b"\x11", bytes([level]), u8(i), pr[1], r)
        if pr[0] != "pair":
            raise ValueError("shape")
        a, b = sub(level - 1, 2 * i, pr[1]), sub(level - 1, 2 * i + 1, pr[2])
        return H(b"\x11", bytes([level]), u8(i), H(b"\x12", a, b), Z)
    for (level, i), root, pr in zip(peaks, digest, proof):
        if sub(level, i, pr) != root:
            raise ValueError("root mismatch")
    return sorted(found, key=lambda e: e.pos)

def lookup_bytes(pr):
    if pr[0] == "leaf":
        return 72
    if pr[0] == "idx":
        return 32 + proof_bytes(pr[2])
    return lookup_bytes(pr[1]) + lookup_bytes(pr[2])

def owner_monitor(f, e):
    """Owner of entry e checks every indexed ancestor. Returns (bytes, ok)."""
    total, ok = 0, True
    for level in range(1, f.h + 1):
        i = e.pos >> level
        if not indexed(f.policy, level, i) or ((i + 1) << level) > f.n:
            continue
        pr = f.idx[(level, i)].prove(e.kh)
        total += 32 + proof_bytes(pr)
        r, es = index_verify(e.kh, level, i << level, (i + 1) << level, pr)
        if H(b"\x11", bytes([level]), u8(i), f.ch[(level, i)], r) != f.node[(level, i)] or all(x.pos != e.pos for x in es):
            ok = False
    return total, ok

def make_entries(n, seed, repeat=0.1):
    rng = random.Random(seed)
    keys = []
    out = []
    for p in range(n):
        if keys and rng.random() < repeat:
            k = rng.choice(keys)
        else:
            k = H(b"key", rng.randbytes(16)); keys.append(k)
        out.append(Entry(p, k, H(b"val", u8(p))))
    return out, keys

if __name__ == "__main__":
    h = int(sys.argv[1]) if len(sys.argv) > 1 else 12
    n = 1 << h
    E, keys = make_entries(n, 20261129)
    res = {"h": h, "n": n}
    truth = {}
    for e in E:
        truth.setdefault(e.kh, []).append(e.pos)
    for policy in ["all", "left", "quad"]:
        rng = random.Random(7)                      # identical queries for every policy
        times = sorted(set([n - 1, n, (1 << (h - 1)) - 1, n - 2] + [rng.randrange(1, n + 1) for _ in range(40)]))
        f = Forest(policy, E)
        lmax, lsum, cnt = 0, 0, 0
        for t in times:
            dg = f.digest(t)
            qs = [rng.choice(keys) for _ in range(12)] + [H(b"absent", u8(j)) for j in range(4)]
            for kh in qs:
                pr = f.lookup(kh, t)
                got = [e.pos for e in verify_lookup(policy, kh, t, dg, pr)]
                assert got == [p for p in truth.get(kh, []) if p < t], (policy, t)
                b = sum(lookup_bytes(x) for x in pr)
                lmax, lsum, cnt = max(lmax, b), lsum + b, cnt + 1
        mb = []
        for e in E:
            b, ok = owner_monitor(f, e)
            assert ok
            mb.append(b)
        res[policy] = dict(lookup_max_bytes=lmax, lookup_mean_bytes=round(lsum / cnt), monitor_max_bytes=max(mb),
                           monitor_mean_bytes=round(sum(mb) / n), index_nodes=f.index_nodes)
        # omission attack on the largest indexed left-spine node that contains entry 5
        lvl = max(l for l in range(1, h) if indexed(policy, l, 0))
        victim = E[5]
        bad = Forest(policy, E, attack=(lvl, 0, victim.pos))
        t = 1 << lvl
        got = verify_lookup(policy, victim.kh, t, bad.digest(t), bad.lookup(victim.kh, t))
        hidden = victim.pos not in [e.pos for e in got]
        _, ok = owner_monitor(bad, victim)
        other = next(e for e in E[:t] if e.kh != victim.kh)
        _, ok_other = owner_monitor(bad, other)
        # a forged proof (flip one sibling) must be rejected
        pr = f.lookup(victim.kh, t)
        rejected = False
        try:
            x = pr[0]
            x[2][1][0] = bytes(32)
            verify_lookup(policy, victim.kh, t, f.digest(t), pr)
        except ValueError:
            rejected = True
        res[policy]["attack"] = dict(level=lvl, lookup_accepts_omission=hidden, victim_owner_detects=not ok,
                                     bystander_detects=not ok_other, tampered_proof_rejected=rejected)
        print(policy, res[policy], flush=True)
    json.dump(res, open(f"forest_result_h{h}.json", "w"), indent=1)
