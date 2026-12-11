#!/usr/bin/env python3
# T2 design toy end-to-end correctness test (research/foldlog/t2/DESIGN.md, LEMMAS.md).
# Small parameters, exact integer arithmetic, exact multiset comparisons.
# This is a correctness test of the design's relations. NOT a performance measurement,
# NOT a security proof, NOT the Rust prototype.

import itertools, random, sys

# ---------- parameters (toy) ----------
N_SLOTS = 8          # ranks per T2 layer
NLIMB = 2            # limbs per label key
BASE = 16            # limb base (4 bits)
SENT = BASE - 1      # sentinel limb value
ADDR_BITS = 6

def encode_label(b: bytes):
    """canonical: bytes in 1..BASE-1, padded with 0; key = NLIMB limbs (big-endian nibbles)."""
    assert all(1 <= x < BASE for x in b), "label bytes must be in [1, 15] (0 excludes terminator)"
    assert len(b) <= NLIMB
    limbs = list(b) + [0] * (NLIMB - len(b))
    return tuple(limbs)

def tag_of(b: bytes) -> int:
    import hashlib
    return int.from_bytes(hashlib.sha256(b"L" + b).digest()[:8], "little") & ((1 << ADDR_BITS) - 1)

# ---------- cell / table ----------
class Cell:
    __slots__ = ("addr", "tag", "value", "serial", "epoch", "limbs")
    def __init__(self, addr, tag, value, serial, epoch, limbs):
        self.addr, self.tag, self.value, self.serial, self.epoch, self.limbs = addr, tag, value, serial, epoch, limbs
    def full(self):   return (self.addr, self.tag, self.value, self.serial, self.epoch) + tuple(self.limbs)
    def pad(self):    return (self.addr, self.tag, self.value, self.serial, self.epoch) + (0,) * NLIMB
    def __eq__(self, o):  return isinstance(o, Cell) and self.full() == o.full()
    def __hash__(self):   return hash(self.full())

def key(cell):  # lex order on limbs only (0x00 padding gives byte order)
    return tuple(cell.limbs)

class Layer:
    """T1 cells + T2 placement (sorted mirror) + gadget aux columns."""
    def __init__(self, cells):
        self.t1 = list(cells)                       # multiset
        self.t2 = sorted(cells, key=key)            # ranks 0..M-1; stable = non-strict duplicates ok
        self.M = len(self.t2)
        assert self.M <= N_SLOTS
        # slot columns over ranks 0..N_SLOTS-1; unoccupied = sentinel
        self.occ = [1 if r < self.M else 0 for r in range(N_SLOTS)]
        self.limbs = [list(self.t2[r].limbs) if r < self.M else [SENT] * NLIMB for r in range(N_SLOTS)]
        self.occ_sum = [sum(self.occ[:r + 1]) for r in range(N_SLOTS)]
        self.build_aux()

    def build_aux(self):
        n = N_SLOTS
        wrap = [0] * n; wrap[n - 1] = 1
        self.wrap = wrap
        self.s_occ = [self.occ[(r + 1) % n] for r in range(n)]
        self.s_osum = [self.occ_sum[(r + 1) % n] for r in range(n)]
        self.occ_f = [self.s_occ[r] * (1 - wrap[r]) for r in range(n)]
        self.sf = [self.s_osum[r] + wrap[r] * ((self.occ_sum[r] + self.s_occ[r]) - self.s_osum[r]) for r in range(n)]
        self.s_l = [[self.limbs[(r + 1) % n][j] for j in range(NLIMB)] for r in range(n)]
        self.n_j = [[self.s_l[r][j] + wrap[r] * (SENT - self.s_l[r][j]) for j in range(NLIMB)] for r in range(n)]
        self.eq = [[1 if self.limbs[r][j] == self.n_j[r][j] else 0 for j in range(NLIMB)] for r in range(n)]
        self.p = [[1] * (NLIMB + 1) for _ in range(n)]
        for r in range(n):
            for j in range(NLIMB):
                self.p[r][j + 1] = self.p[r][j] * self.eq[r][j]
        self.first = [[self.p[r][j] * (1 - self.eq[r][j]) for j in range(NLIMB)] for r in range(n)]
        self.d = [[self.first[r][j] * (self.n_j[r][j] - self.limbs[r][j] - 1) for j in range(NLIMB)] for r in range(n)]
        self.d_lo = [[self.d[r][j] % 16 for j in range(NLIMB)] for r in range(n)]
        self.d_hi = [[self.d[r][j] // 16 for j in range(NLIMB)] for r in range(n)]

    def violations(self):
        """evaluate every L2 constraint family; returns list of messages."""
        v = []; n = N_SLOTS
        for r in range(n):
            if self.occ_f[r] * (1 - self.occ[r]) != 0: v.append(f"monotone r={r}")
            if self.sf[r] - self.occ_sum[r] - self.s_occ[r] != 0: v.append(f"recur r={r}")
            if (1 - self.occ[r]) * (self.limbs[r][j] if False else 0) != 0: pass
            for j in range(NLIMB):
                if (1 - self.occ[r]) * (self.limbs[r][j] - SENT) != 0: v.append(f"sentinel r={r} j={j}")
                if self.eq[r][j] * (self.limbs[r][j] - self.n_j[r][j]) != 0: v.append(f"eq r={r} j={j}")
                if self.first[r][j] - self.p[r][j] * (1 - self.eq[r][j]) != 0: v.append(f"first r={r} j={j}")
                if not (0 <= self.d_lo[r][j] < 16 and 0 <= self.d_hi[r][j] < 16): v.append(f"range r={r} j={j}")
                if self.d[r][j] != self.d_lo[r][j] + 16 * self.d_hi[r][j]: v.append(f"decomp r={r} j={j}")
            if self.p[r][0] != 1: v.append(f"p0 r={r}")
            if sum(self.first[r]) != 1 - self.p[r][NLIMB]: v.append(f"firstsum r={r}")
            # pinned one-hots: z0 at slot 0, endr at last slot, wrap at last slot
        if self.occ_sum[0] != self.occ[0]: v.append("z0")
        if self.occ_sum[-1] != self.M: v.append("endr M")
        if self.wrap[-1] != 1 or any(self.wrap[:-1]): v.append("wrap")
        return v

def proj(c: Cell): return (c.addr, c.tag, c.value, c.serial, c.epoch)

def multiset_eq(a, b):
    return sorted(a) == sorted(b)

def equation_check(t1_in, t2_in, t1_out, t2_out, X):
    """T2_out + pad(T1_out) == T2_in + pad(T1_in) + X_full + pad(X_shared) as multisets."""
    lhs = [c.full() for c in t2_out] + [c.pad() for c in t1_out]
    rhs = [c.full() for c in t2_in] + [c.pad() for c in t1_in] + [c.full() for c in X] + [c.pad() for c in X]
    return multiset_eq(lhs, rhs)

# ---------- reader ----------
def reader(layer: Layer, lo_key, hi_key, per_row_check=True):
    """per-layer boundary + enumeration; returns rows whose key in [lo,hi] or an error."""
    if layer.M == 0: return []
    keys = [tuple(layer.limbs[r]) for r in range(layer.M)]
    # binary search boundaries (strict)
    import bisect
    r1 = bisect.bisect_left(keys, lo_key)          # first rank with key >= lo
    r2 = bisect.bisect_right(keys, hi_key) - 1     # last rank with key <= hi
    if r1 > r2: return []
    rows = []
    for r in range(r1, r2 + 1):
        c = layer.t2[r]
        if per_row_check:
            assert encode_label(bytes([x for x in c.limbs if x != 0])) == tuple(c.limbs), "canonical"
            assert tag_of(bytes([x for x in c.limbs if x != 0])) == c.tag, "hash join"
        rows.append(c)
    return rows

# ---------- honest run and attacks ----------
def main():
    rng = random.Random(7)
    alphabet = list(range(1, BASE))
    def rand_label(maxlen=NLIMB):
        return bytes(rng.choice(alphabet) for _ in range(rng.randint(1, maxlen)))
    labels = {}
    cells = []
    seen = set()
    while len(cells) < N_SLOTS - 2:
        b = rand_label()
        if b in seen: continue
        seen.add(b)
        cells.append(Cell(tag_of(b), tag_of(b), rng.randrange(100), len(cells), 1, encode_label(b)))
        labels[b] = cells[-1]
    print(f"honest: {len(cells)} cells")

    # epoch 1: flush from empty: T1_in/T2_in empty, X = cells
    L_in = Layer([]); L_out = Layer(cells)
    ok_eq = equation_check([], [], L_out.t1, L_out.t2, cells)
    v = L_out.violations()
    print("eq:", ok_eq, "violations:", v[:3], "count", len(v))
    assert ok_eq and not v
    # reader: random ranges
    ks = sorted((tuple(c.limbs), c) for c in cells)
    for _ in range(50):
        i, j = sorted(rng.randrange(len(ks)) for _ in range(2))
        lo, hi = ks[i][0], ks[j][0]
        got = reader(L_out, lo, hi)
        want = [c for k, c in ks if lo <= k <= hi]
        assert sorted((c.full() for c in got)) == sorted((c.full() for c in want)), "completeness"
    print("reader completeness on 50 random ranges: ok")

    # attack 1 (F1): a merge that preserves shared tuples but rewrites a carried limb.
    # Input side = the honest tables; output T2 = forged. The padded equation must fail.
    forged = list(L_out.t2)
    v0 = forged[0]
    forged[0] = Cell(v0.addr, v0.tag, v0.value, v0.serial, v0.epoch,
                     ((v0.limbs[0] % (BASE - 1)) + 1, v0.limbs[1]))
    forged = sorted(forged, key=key)
    print("attack1 (rewrite carried limb) eq:", equation_check(L_out.t1, L_out.t2, L_out.t1, forged, []), "(expect False)")
    print("  honest merge eq:", equation_check(L_out.t1, L_out.t2, L_out.t1, L_out.t2, []), "(expect True)")

    # HOLE in v3 (found 2026-12-05 by re-derivation): the single padded equation lets a cell
    # move from the T1 class to the T2 class. Drop c from T1_out, add z = (c's shared tuple,
    # all-zero limbs) to T2_out: z.full() == c.pad(), so the equation still holds.
    c = L_out.t1[0]
    z = Cell(c.addr, c.tag, c.value, c.serial, c.epoch, (0,) * NLIMB)
    t1_del = L_out.t1[1:]
    t2_plus = sorted(L_out.t2 + [z], key=key)
    print("v3 HOLE (delete from T1 via zero-limb T2 row) eq:",
          equation_check(L_out.t1, L_out.t2, t1_del, t2_plus, []), "(True = the v3 equation is unsound)")

    # attack 2: unsorted T2 placement with honest cells; gadget/invariants must trip
    shuffled = list(L_out.t2); rng.shuffle(shuffled)
    if any(key(shuffled[i]) > key(shuffled[i + 1]) for i in range(len(shuffled) - 1)):
        Lb = Layer.__new__(Layer)
        Lb.t1 = list(L_out.t1); Lb.t2 = shuffled; Lb.M = len(shuffled)
        Lb.occ = [1] * Lb.M + [0] * (N_SLOTS - Lb.M)
        Lb.limbs = [list(c.limbs) for c in shuffled] + [[SENT] * NLIMB] * (N_SLOTS - Lb.M)
        Lb.occ_sum = [sum(Lb.occ[:r + 1]) for r in range(N_SLOTS)]
        Lb.build_aux()
        print("attack2 (unsorted placement) violations:", len(Lb.violations()), "(expect >0)")

    # attack 3: occ=1 beyond M (hide a cell beyond the claimed prefix)
    Lc = Layer(cells)
    Lc.M = len(cells) - 1                      # claim smaller prefix
    Lc.violations()
    print("attack3 (shrunken M against occ) violations:", len(Lc.violations()), "(expect >0, endr)")

    # attack 4: fake-limb copy in another position; reader must reject on hash join
    fake = list(L_out.t2)
    victim = fake[0]
    fake[0] = Cell(victim.addr, victim.tag, victim.value, victim.serial, victim.epoch,
                   tuple((x + 1) % BASE if i == 0 else x for i, x in enumerate(victim.limbs)))
    Ld = Layer.__new__(Layer)
    Ld.t2 = fake; Ld.M = len(fake); Ld.t1 = list(L_out.t1)
    Ld.occ = [1] * Ld.M + [0] * (N_SLOTS - Ld.M)
    Ld.limbs = [list(c.limbs) for c in fake] + [[SENT] * NLIMB] * (N_SLOTS - Ld.M)
    Ld.occ_sum = [sum(Ld.occ[:r + 1]) for r in range(N_SLOTS)]
    Ld.build_aux()
    rejected = False
    try:
        reader(Ld, (0, 0), (SENT, SENT))
    except AssertionError:
        rejected = True
    print("attack4 (fake limbs, reader hash join) rejected:", rejected, "(expect True)")

if __name__ == "__main__":
    main()
