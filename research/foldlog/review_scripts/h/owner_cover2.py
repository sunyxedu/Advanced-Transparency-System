#!/usr/bin/env python3
"""Second-pass check of the owner-monitoring rule (b) (v2/OWNER_RULE_revised.md) and of its two implications.

Ideal run: every 'u*' (unopenable) candidate replaced by 'x*' (openable but invalid), so every query has a proof and "opened" is
the exact set of positions the reader must open ("leaf" is well defined).  Checked per instance:
  SUB   (implication (1), stronger as an opened-set inclusion): for every s <= u <= u2, opened(H[s,u2]) ⊇ opened(H[u,u]), and the
        entries of H[u,u] are a subset of the entries of H[s,u2].
  NSUB  (implication (ii) replaced by the stronger (2')): for every query N(s2,u2) that returns an entry x of epoch u with
        s2 <= u <= u2: opened(N(0,u)) ⊆ opened(N(s2,u2)) and N(0,u) returns x; also opened(N(u,u)) ⊆ opened(N(s2,u2)).
  RULE  READER (union of entries of every query) ⊆ union over u of (entries of H[u,u]), on the ideal run.
  RULE-REAL  on the real instance (unopenable kept): READER-REAL (every query that has a proof) ⊆ OWNER-B-REAL (per the rule).
kinds: 'single' listings only, or 'multi' (positions listed under two colliding tags).
usage: owner_cover2.py CAP N E MODE [SAMPLES SEED]    (SAMPLES=0: all instances with exactly N positions; N=0: structured random)
"""
import sys, itertools, random
import os
from multiprocessing import Pool
from model import build_tree, path_sets, walk, visible, Stuck, INF

def kinds_for(cap, mode):
    ks = [None] + [('E', b) for b in range(cap + 1)] + [('S', s) for s in range(cap)]
    ks += [('xE', b) for b in range(cap + 1)] + [('xS', s) for s in range(cap)]
    ks += [('uE', b) for b in range(cap + 1)] + [('uS', s) for s in range(cap)]
    return ks

def ideal(kind):
    out = []
    for kd in kind:
        if kd is None: out.append(None); continue
        ls = []
        for l in ([kd] if not isinstance(kd[0], tuple) else list(kd)):
            ls.append(('x' + l[0][1], l[1]) if l[0][0] == 'u' else l)
        out.append(ls[0] if len(ls) == 1 else tuple(ls))
    return tuple(out)

def run(inst, cap, tree, all_, since, upto):
    try:
        h, beta, probes, opened, reached = walk(inst, cap, tree, all_, since, upto); return (h, set(opened))
    except Stuck: return None

def check(job):
    """counters: 0 history queries (ideal) | 1 SUB triples (s,u2,u) checked | 2 SUB violations | 3 NSUB cases (newest query returning an
    entry of epoch u) | 4 NSUB violations | 5 instances where RULE fails on the ideal run | 6 instances where RULE fails on the real run"""
    cap, E, insts, mode = job; tree = build_tree(cap); st = [0] * 7; ex = [None] * 7
    for eps, kd0 in insts:
        inst = (eps, kd0); iid = (eps, ideal(kd0))
        ih = {}
        for upto in range(1, E + 1):
            for since in range(0, upto + 1):
                ih[(since, upto)] = run(iid, cap, tree, True, since, upto); st[0] += 1
        # SUB: implication (1) as an inclusion of opened sets and of entries
        for (s, u2), r in ih.items():
            for u in range(max(s, 1), u2 + 1):
                st[1] += 1; h = ih[(u, u)]
                if h is None or r is None or not h[1] <= r[1] or not set(h[0]) <= set(r[0]):
                    st[2] += 1; ex[2] = ex[2] or (inst, s, u2, u)
        # NSUB: (2'), no hypothesis on H[u,u]; every since-filter of the reader's newest-value query
        inew = {}
        for u2 in range(1, E + 1):
            for s2 in range(0, u2 + 1):
                r = run(iid, cap, tree, False, s2, u2); inew[(s2, u2)] = r
                for x in r[0]:
                    u = x[1]; st[3] += 1
                    n1 = run(iid, cap, tree, False, 0, u); n2 = run(iid, cap, tree, False, u, u)
                    if not (s2 <= u <= u2) or not n1[1] <= r[1] or x not in n1[0] or not n2[1] <= r[1] or x not in n2[0]:
                        st[4] += 1; ex[4] = ex[4] or (inst, 'N', s2, u2, u)
        # RULE on the ideal run: everything any query shows is in the union of the single-epoch histories
        reader = set(); owner = set()
        for r in list(ih.values()) + list(inew.values()): reader |= set(r[0])
        for u in range(1, E + 1): owner |= set(ih[(u, u)][0])
        if not reader <= owner: st[5] += 1; ex[5] = ex[5] or (inst, sorted(reader - owner))
        # RULE on the real instance (unopenable positions kept): reader = every query of either kind and every (since, upto) that has
        # a proof; owner = H[u,u], else N(0,u), for every u
        rh = {}; rn = {}
        for upto in range(1, E + 1):
            for since in range(0, upto + 1):
                rh[(since, upto)] = run(inst, cap, tree, True, since, upto); rn[(since, upto)] = run(inst, cap, tree, False, since, upto)
        reader = set(); owner = set()
        for r in list(rh.values()) + list(rn.values()):
            if r is not None: reader |= set(r[0])
        for u in range(1, E + 1):
            h = rh[(u, u)]
            if h is not None: owner |= set(h[0])
            elif rn[(0, u)] is not None: owner |= set(rn[(0, u)][0])
        if not reader <= owner: st[6] += 1; ex[6] = ex[6] or ('REAL', inst, sorted(reader - owner))
    return tuple(st), ex

if __name__ == "__main__":
    cap, N, E, mode = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
    samples = int(sys.argv[5]) if len(sys.argv) > 5 else 0; seed = int(sys.argv[6]) if len(sys.argv) > 6 else 1
    ks = kinds_for(cap, mode); insts = []
    if samples == 0:
        for eps in itertools.combinations_with_replacement(range(1, E + 1), N):
            for kd in itertools.product(ks, repeat=N): insts.append((eps, kd))
    else:
        rng = random.Random(seed)
        for _ in range(samples):
            if N == 0:   # structured: seals on the paths to random leaves, then random candidates, incl. unopenable and collisions
                items = []; leaves = [rng.randint(0, cap) for _ in range(rng.randint(1, 2))]
                ps = path_sets(build_tree(cap))
                for b in leaves:
                    for s_ in ps[b][0]:
                        if rng.random() < 0.9: items.append((rng.randint(1, E), ('S', s_)))
                    for s_ in ps[b][1]:
                        if rng.random() < 0.3: items.append((rng.randint(1, E), ('S', s_)))
                    for _ in range(rng.randint(0, 3)): items.append((rng.randint(1, E), ('E', b)))
                for _ in range(rng.randint(0, 3)): items.append((rng.randint(1, E), rng.choice([('uE', rng.randint(0, cap)), ('uS', rng.randrange(cap)), ('E', rng.randint(0, cap))])))
                items.sort(key=lambda x: x[0])
                eps = tuple(x[0] for x in items); kd = tuple(x[1] for x in items); insts.append((eps, kd)); continue
            eps = tuple(sorted(rng.randint(1, E) for _ in range(N)))
            kd = []
            for _ in range(N):
                c = rng.random()
                if c < 0.12: kd.append(None)
                elif c < 0.30: kd.append(('uE', rng.randint(0, cap)) if rng.random() < 0.5 else ('uS', rng.randrange(cap)))
                else: kd.append(rng.choice(ks))
            kd = tuple(kd)
            if mode == 'multi':
                kd2 = []
                for l in kd:
                    if l is not None and l[0][0] != 'u' and rng.random() < 0.3:
                        o = (rng.choice(['xE', 'xS']), rng.randint(0, cap) if rng.random() < 0.5 else rng.randrange(cap))
                        l = (l, o)
                    kd2.append(l)
                kd = tuple(kd2)
            insts.append((eps, kd))
    chunk = max(1, len(insts) // 64); jobs = [(cap, E, insts[i:i + chunk], mode) for i in range(0, len(insts), chunk)]
    with Pool(int(os.environ.get('POOL', '4'))) as pool: res = pool.map(check, jobs)
    tot = [sum(r[0][i] for r in res) for i in range(7)]
    f = lambda i: next((r[1][i] for r in res if r[1][i] is not None), None)
    print("owner_cover2 cap=%d N=%d E=%d mode=%s samples=%d: instances=%d | history queries=%d | SUB (1) triples=%d violations=%d | NSUB (2') cases=%d violations=%d | RULE ideal: instances failing=%d | RULE real: instances failing=%d"
          % (cap, N, E, mode, samples, len(insts), tot[0], tot[1], tot[2], tot[3], tot[4], tot[5], tot[6]))
    for i in (2, 4, 5, 6):
        if f(i) is not None: print("   COUNTEREXAMPLE[%d]:" % i, f(i))
