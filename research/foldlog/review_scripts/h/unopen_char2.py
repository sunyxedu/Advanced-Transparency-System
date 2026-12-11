#!/usr/bin/env python3
"""Second-pass check of the characterisation of which queries one unopenable position blocks (section 8.3 capability 3), with
SEVERAL unopenable positions, forged (valid) seals that steer the search, colliding tags, and the general statement it rests on.

For each instance and query, with the ideal run = every 'u*' candidate treated as invalid ('x*', still opened):
  GEN   stuck  <=>  the ideal run opens at least one unopenable position                      (the exact general statement)
  SEAL  for an unopenable under sigma_s at position p (epoch u): the text's condition
        [upto >= u and no valid seal of s before p and s is asked by the ideal run]  <=>  p opened by the ideal run
  BOTH  for an unopenable under tau_b at position p (epoch u): the text's conditions
        history: [since <= u <= upto and b touched and start(b) <= u <= end(b)]
        newest:  [since <= u <= upto and b touched and start(b) <= u <= end(b) and no visible entry with key > (b,0,p)]
        each  <=>  p opened by the ideal run
  UPTO  a query with upto < epoch(u) never opens an unopenable position of epoch u (never stuck because of it)
usage: unopen_char2.py CAP N E MODE [SAMPLES SEED]     (MODE single|multi; samples=0: all instances with exactly N positions)
"""
import sys, itertools, random
import os
from multiprocessing import Pool
from model import build_tree, path_sets, walk, visible, Stuck

ALLU = True
def kinds_for(cap):
    ks = [None] + [('E', b) for b in range(cap + 1)] + [('S', s) for s in range(cap)] + [('xE', b) for b in range(cap + 1)] + [('xS', s) for s in range(cap)]
    if ALLU: ks += [('uE', b) for b in range(cap + 1)] + [('uS', s) for s in range(cap)]
    return ks

def ideal(kind):
    out = []
    for kd in kind:
        if kd is None: out.append(None); continue
        ls = [('x' + l[0][1], l[1]) if l[0][0] == 'u' else l for l in ([kd] if not isinstance(kd[0], tuple) else list(kd))]
        out.append(ls[0] if len(ls) == 1 else tuple(ls))
    return tuple(out)

def unl(kd):
    return [l for l in ([kd] if kd is not None and not isinstance(kd[0], tuple) else list(kd) if kd is not None else []) if l[0][0] == 'u']

def check(job):
    cap, E, insts = job; tree = build_tree(cap); psets = path_sets(tree)
    st = [0] * 6; ex = [None] * 6
    for eps, kd in insts:
        kinds = kd; iid = (eps, ideal(kd)); N = len(eps)
        for upto in range(1, E + 1):
            vis, win, e = visible(iid, cap, psets, upto)
            for since in range(0, upto + 1):
                for all_ in (True, False):
                    ideal_opened = set(walk(iid, cap, tree, all_, since, upto)[3])
                    try: walk((eps, kinds), cap, tree, all_, since, upto); stuck = False
                    except Stuck: stuck = True
                    opens_u = any(p in ideal_opened for p in range(N) if unl(kinds[p]))
                    st[0] += 1
                    if stuck != opens_u:
                        st[1] += 1; ex[1] = ex[1] or ((eps, kinds), all_, since, upto, stuck, sorted(p for p in ideal_opened if unl(kinds[p])))
                    for p in range(N):
                        for (nm, blk) in unl(kinds[p]):
                            u = eps[p]
                            if nm == 'uS':
                                s = blk; earlier = any(('S', s) in ([k] if k is not None and not isinstance(k[0], tuple) else list(k) if k is not None else []) for k in kinds[:p])
                                # "s is asked" is the ideal run's PROBE LIST, not where its answer was opened (that would make the
                                # text's condition partly circular: an opened p implies s was probed)
                                ideal_probes = set(walk(iid, cap, tree, all_, since, upto)[2])
                                asks = s < cap and s in ideal_probes
                                st[2] += 1
                                if (p in ideal_opened) != (upto >= u and not earlier and asks):
                                    st[3] += 1; ex[3] = ex[3] or ((eps, kinds), p, all_, since, upto, p in ideal_opened, upto >= u and not earlier and asks)
                            else:
                                b = blk; start, end, touched = win[b]
                                base = since <= u <= upto and touched and start <= u <= end
                                if all_:
                                    cond = base
                                else:
                                    cond = base and not any(key > (b, 0, p) for key, _, _ in vis)
                                st[4] += 1
                                if (p in ideal_opened) != cond:
                                    st[5] += 1; ex[5] = ex[5] or ((eps, kinds), p, all_, since, upto, p in ideal_opened, cond)
        # UPTO
        for p in range(N):
            for (nm, blk) in unl(kinds[p]):
                for upto in range(1, min(E, eps[p] - 1) + 1):
                    for since in range(0, upto + 1):
                        for all_ in (True, False):
                            if p in set(walk(iid, cap, tree, all_, since, upto)[3]):
                                st[1] += 1; ex[1] = ex[1] or ('UPTO', (eps, kinds), p, upto, since, all_)
    return tuple(st), ex

if __name__ == "__main__":
    cap, N, E, mode = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
    samples = int(sys.argv[5]) if len(sys.argv) > 5 else 0; seed = int(sys.argv[6]) if len(sys.argv) > 6 else 1
    ks = kinds_for(cap); insts = []
    if samples == 0:
        for eps in itertools.combinations_with_replacement(range(1, E + 1), N):
            for kd in itertools.product(ks, repeat=N): insts.append((eps, kd))
    else:
        rng = random.Random(seed)
        for _ in range(samples):
            if N == 0:
                ps = path_sets(build_tree(cap)); items = []
                for b in [rng.randint(0, cap) for _ in range(rng.randint(1, 2))]:
                    for s_ in ps[b][0]:
                        if rng.random() < 0.9: items.append((rng.randint(1, E), ('S', s_)))
                    for s_ in ps[b][1]:
                        if rng.random() < 0.3: items.append((rng.randint(1, E), ('S', s_)))
                    for _ in range(rng.randint(0, 3)): items.append((rng.randint(1, E), ('E', b)))
                for _ in range(rng.randint(1, 4)):
                    items.append((rng.randint(1, E), rng.choice([('uE', rng.randint(0, cap)), ('uS', rng.randrange(cap)), ('xE', rng.randint(0, cap)), ('E', rng.randint(0, cap))])))
                items.sort(key=lambda x: x[0]); insts.append((tuple(x[0] for x in items), tuple(x[1] for x in items))); continue
            eps = tuple(sorted(rng.randint(1, E) for _ in range(N)))
            kd = []
            for _ in range(N):
                c = rng.random()
                if c < 0.1: kd.append(None)
                elif c < 0.4: kd.append(('uE', rng.randint(0, cap)) if rng.random() < 0.5 else ('uS', rng.randrange(cap)))
                else: kd.append(rng.choice(ks))
            if mode == 'multi':
                kd2 = []
                for l in kd:
                    if l is not None and l[0][0] != 'u' and rng.random() < 0.3:
                        kd2.append((l, (rng.choice(['xE', 'xS']), rng.randint(0, cap) if rng.random() < 0.5 else rng.randrange(cap))))
                    else: kd2.append(l)
                kd = kd2
            insts.append((eps, tuple(kd)))
    # make sure there is at least one unopenable in random runs
    insts = [x for x in insts if any(unl(k) for k in x[1])] if samples else insts
    chunk = max(1, len(insts) // 64); jobs = [(cap, E, insts[i:i + chunk]) for i in range(0, len(insts), chunk)]
    with Pool(int(os.environ.get('POOL', '4'))) as pool: res = pool.map(check, jobs)
    tot = [sum(r[0][i] for r in res) for i in range(6)]
    f = lambda i: next((r[1][i] for r in res if r[1][i] is not None), None)
    print("unopen_char2 cap=%d N=%d E=%d mode=%s samples=%d: instances=%d | GEN queries=%d violations=%d | SEAL positions/query=%d violations=%d | BLOCK positions/query=%d violations=%d"
          % (cap, N, E, mode, samples, len(insts), tot[0], tot[1], tot[2], tot[3], tot[4], tot[5]))
    for e in (f(1), f(3), f(5)): print("   example:", e)
