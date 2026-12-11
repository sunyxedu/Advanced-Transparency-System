#!/usr/bin/env python3
"""Abstract check of the definitional lemmas of 8.3 over ALL assignments of seal epochs e(s) in {1..E, inf}^cap
(out-of-order, tied and missing seals), independent of positions:
   ORD   touched b < b'  =>  end(b) <= start(b')
   W-E   an ordinary entry of block b stamped eps is visible w.r.t. e_t  <=>  visible w.r.t. e_eps      (all b, eps <= t <= E)
   W-S   seal(b-1) (stamped eps = e(b-1)) is visible w.r.t. e_t          <=>  visible w.r.t. e_eps      (all b >= 1, eps <= t <= E)
   MONO  listing every potentially visible item in the order of the definition (block; ordinary entries; the sealing entry last),
         the epochs are non-decreasing (ordinary entries of block b may carry any epoch of [start(b), end(b)])
   ANS   block b is the canonical block at the end of epoch t  <=>  b touched and start(b) <= t < end(b)   (half-open)
   HON   if e is non-decreasing in s (honest writer): start(b) = e(b-1), end(b) = e(b), every block up to the first unsealed one touched
usage: abstract_check.py CAP E [SAMPLES SEED]      (SAMPLES > 0: random assignments instead of all)
"""
import sys, itertools, random
from multiprocessing import Pool
from model import build_tree, path_sets, canonical, INF

def check(args):
    cap, E, first, samples, seed = args
    tree = build_tree(cap); ps = path_sets(tree); vals = list(range(1, E + 1)) + [INF]; n = 0; closed_diff = 0; hon = 0
    rnd = random.Random(seed)
    it = (tuple(rnd.choice(vals) for _ in range(cap)) for _ in range(samples)) if samples else ((first,) + r for r in itertools.product(vals, repeat=cap - 1))
    for ev in it:
        n += 1
        win = {}
        for t in range(0, E + 1):
            et = [v if v <= t else INF for v in ev]
            w = {}
            for b, (plus, minus) in ps.items():
                st = max([et[s] for s in plus], default=0); en = min([et[s] for s in minus], default=INF)
                w[b] = (st, en, all(et[s] < INF for s in plus) and st <= en)
            win[t] = (w, et)
        wE, eE = win[E]
        tb = sorted(b for b in wE if wE[b][2])
        for i in range(len(tb)):
            for j in range(i + 1, len(tb)):
                if not wE[tb[i]][1] <= wE[tb[j]][0]: return ('ORD', ev, tb[i], tb[j])
        for b in ps:
            for eps in range(1, E + 1):
                ref = win[eps][0][b]; r = ref[2] and ref[0] <= eps <= ref[1]
                for t in range(eps, E + 1):
                    x = win[t][0][b]
                    if (x[2] and x[0] <= eps <= x[1]) != r: return ('W-E', ev, b, eps, t)
            if b >= 1 and ev[b - 1] < INF:
                eps = ev[b - 1]; ref, eref = win[eps]; r = ref[b][2] and eref[b - 1] == ref[b][0]
                for t in range(eps, E + 1):
                    x, et = win[t]
                    if (x[b][2] and et[b - 1] == x[b][0]) != r: return ('W-S', ev, b, eps, t)
        # MONO: groups in definition order: (b, ordinary) then (b, seal) ; seal(b) is visible through leaf b+1
        last = 0
        for b in range(0, cap + 1):
            st, en, tch = wE[b]
            if tch:
                lo, hi = st, min(en, E)
                if lo <= hi:
                    if lo < last: return ('MONO-E', ev, b)
                    last = hi
            if b < cap and wE[b + 1][2] and eE[b] == wE[b + 1][0]:
                if eE[b] < last: return ('MONO-S', ev, b)
                last = eE[b]
        for t in range(0, E + 1):
            beta = canonical(tree, win[t][1])
            for b in ps:
                st, en, tch = wE[b]
                if (beta == b) != (tch and st <= t < en): return ('ANS', ev, t, b)
                if (beta == b) != (tch and st <= t <= en): closed_diff += 1
        if all(ev[i] <= ev[i + 1] for i in range(cap - 1)):
            hon += 1
            for b in range(cap + 1):
                if b >= 1 and ev[b - 1] == INF: break
                st, en, tch = wE[b]
                if not tch or st != (ev[b - 1] if b >= 1 else 0) or en != (ev[b] if b < cap else INF): return ('HON', ev, b)
    return ('ok', n, closed_diff, hon)

if __name__ == '__main__':
    cap, E = int(sys.argv[1]), int(sys.argv[2]); samples = int(sys.argv[3]) if len(sys.argv) > 3 else 0; seed = int(sys.argv[4]) if len(sys.argv) > 4 else 1
    vals = list(range(1, E + 1)) + [INF]
    jobs = [(cap, E, None, samples // 8, seed * 100 + i) for i in range(8)] if samples else [(cap, E, v, 0, 0) for v in vals]
    with Pool(8) as pool: res = pool.map(check, jobs)
    bad = [r for r in res if r[0] != 'ok']
    print('cap=%d E=%d %s: %d assignments of seal epochs, %d failures; closed-interval reading of "is the answer during [start,end]" wrong in %d (t, b) cases; %d monotone (honest) assignments'
          % (cap, E, 'random' if samples else 'ALL', sum(r[1] for r in res if r[0] == 'ok'), len(bad), sum(r[2] for r in res if r[0] == 'ok'), sum(r[3] for r in res if r[0] == 'ok')))
    for b in bad[:3]: print('  FAIL', b)
