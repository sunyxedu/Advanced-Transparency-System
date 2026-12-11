"""The incremental pending root of the Python auditor must equal the full recomputation for every list (duplicates, many triples in
one bucket, logb = 0, order), and `Auditor.step` must compute the digest before it commits its state.
usage: python3 -I review_scripts/j/pendroot_check.py"""
import os, random, sys
V2 = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, V2)
import verify_ledger_audit as VA
from verify_lookup import sha
from verify_ledger import lnode

def u64(x): return int(x).to_bytes(8, "little")

def naive(logb, triples):
    """The full table: every bucket is chained from its empty leaf, every level hashes every pair."""
    nb = 1 << logb
    cur = [sha(b"\x30", i.to_bytes(4, "little")) for i in range(nb)]
    for t, pos, ep in triples:
        i = t & (nb - 1)
        cur[i] = sha(b"\x31", cur[i], u64(t), u64(pos), u64(ep))
    while len(cur) > 1:
        cur = [lnode(cur[2 * i], cur[2 * i + 1]) for i in range(len(cur) // 2)]
    return cur[0]

rng = random.Random(20261203)
bad = 0; n = 0
for trial in range(4000):
    logb = rng.choice([0, 0, 1, 2, 3, 4, 6, 10])
    ln = rng.choice([0, 1, 2, 5, 20, 100, 300])
    tn = []
    for _ in range(ln):
        t = rng.getrandbits(64)
        if tn and rng.random() < 0.3:
            t = tn[-1][0]                                   # the same tag again (two labels can share one)
        if tn and rng.random() < 0.3:
            t = (tn[0][0] & ~((1 << logb) - 1)) | (t & ((1 << logb) - 1)) if logb else tn[0][0]   # same bucket
        tn.append((t, rng.getrandbits(64), rng.getrandbits(64)))
    if rng.random() < 0.5:
        rng.shuffle(tn)
    a = VA.pending_root(logb, tn); b = naive(logb, tn); n += 1
    if a != b:
        bad += 1
        if bad <= 5:
            print("DISAGREE logb=%d len=%d" % (logb, len(tn)))
if bad == 0:
    print("pendroot: %d lists (duplicates, many triples in one bucket, logb 0..10, shuffled order): the incremental root equals the full recomputation" % n)
else:
    print("pendroot: %d of %d lists disagree" % (bad, n))

# order matters (the bucket is a chain over the triples in the order given), and both implementations agree on it
t = [(7, 1, 1), (7, 2, 1), (7, 3, 1)]
r1 = VA.pending_root(2, t); r2 = VA.pending_root(2, list(reversed(t)))
print("pendroot: order of the triples changes the root: %s (both implementations agree: %s)" % (r1 != r2, naive(2, t) == r1 and naive(2, list(reversed(t))) == r2))

# the empty table is cached and must not be mutated by pending_root
ls = VA.empty_table(6); ls0 = [bytes(x) for x in ls[0]]
VA.pending_root(6, [(12345, 1, 1), (12345, 2, 1), (999, 3, 1)])
print("pendroot: the cached empty table is unchanged by pending_root: %s; cached: %s" % ([bytes(x) for x in ls[0]] == ls0, VA.empty_table(6) is ls))

# Auditor.step: the digest is computed before the state is committed
par = {"rho": 2, "a": 2, "j0": 2, "g": 2, "b": 2, "deg": 3, "q": 2, "tb": 40, "max_blocks_log": 8}
aud = VA.Auditor(par, 1)
empty = {"tags": (0).to_bytes(4, "little").hex() + "28", "roots": [], "flush": None, "cut": 0, "kept": []}   # n=0, l=tb=40
st0 = (aud.epoch, aud.size, aud.peaks, list(aud.list), aud.index)
d1 = aud.step(empty)
st1 = (aud.epoch, aud.size, aud.peaks, list(aud.list), aud.index)
print("pendroot: an empty epoch is accepted: %s; state epoch %d" % (d1 is not None, aud.epoch))
# a failure while the digest is computed (after the message is checked) leaves the state unchanged
def boom(st): raise ValueError("no digest")
aud.digest_of = boom
r = aud.step(empty)
st2 = (aud.epoch, aud.size, aud.peaks, list(aud.list), aud.index)
print("pendroot: digest_of failing after the checks: step returned None: %s, state unchanged: %s" % (r is None, st2 == st1))
del aud.digest_of
# a MemoryError in the pending table is not caught, but the state is left unchanged
saved = VA.pending_root
def oom(logb, triples): raise MemoryError("no table")
VA.pending_root = oom
try:
    aud.step(empty); raised = False
except MemoryError:
    raised = True
finally:
    VA.pending_root = saved
st3 = (aud.epoch, aud.size, aud.peaks, list(aud.list), aud.index)
print("pendroot: MemoryError while computing the digest propagates: %s, state unchanged: %s" % (raised, st3 == st1))
# a rejected message leaves the state unchanged too
r = aud.step({"tags": "zz", "roots": [], "flush": None, "cut": 0, "kept": []})
st4 = (aud.epoch, aud.size, aud.peaks, list(aud.list), aud.index)
print("pendroot: a malformed message is rejected: %s, state unchanged: %s" % (r is None, st4 == st1))
sys.exit(0 if bad == 0 and st2 == st1 and st3 == st1 and st4 == st1 and d1 is not None else 1)
