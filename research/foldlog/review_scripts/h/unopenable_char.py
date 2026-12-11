#!/usr/bin/env python3
"""Which queries lose their proof when ONE unopenable position is listed under a tag of the label (section 8.3, capability 3)?

Written by the author after review H; it uses the referee's model of the definition (model.py).  For every instance with exactly one
unopenable candidate (position k, epoch u; the other positions carry valid or invalid candidates or nothing) and every query
(newest value or history, since <= upto <= E) it compares "the reader gets stuck" with the characterisation stated in the text:
  under the seal tag of block s:   stuck  <=>  upto >= u, no valid seal of s at an earlier position, and the traversal asks block s
                                               (decided on the same instance with the unopenable position removed);
  under the block tag of block b:  history: stuck  <=>  since <= u <= upto, b is touched and u lies in its window [start(b), end(b)]
                                               (window computed for the queried upto);
                                   newest:  stuck  <=>  the same, and no visible entry later in the order than position k of block b
                                               (computed with the unopenable position treated as invalid).
usage: unopenable_char.py CAP N E [SAMPLES SEED]
"""
import sys, itertools, random
from multiprocessing import Pool
from model import build_tree, path_sets, walk, visible, Stuck

def base_kinds(cap):
    return [None] + [('E', b) for b in range(cap + 1)] + [('S', s) for s in range(cap)] + [('xE', b) for b in range(cap + 1)] + [('xS', s) for s in range(cap)]

def check(job):
    cap, E, insts = job; tree = build_tree(cap); psets = path_sets(tree); n = bad = stuck_n = 0; ex = None
    for eps, kd, k, uk in insts:
        u = eps[k]; inst = (eps, kd[:k] + (uk,) + kd[k + 1:]); gone = (eps, kd[:k] + (None,) + kd[k + 1:])
        for upto in range(1, E + 1):
            vis, win, e = visible(inst, cap, psets, upto)             # the unopenable position counts as invalid here
            for since in range(0, upto + 1):
                for all_ in (True, False):
                    n += 1
                    try: walk(inst, cap, tree, all_, since, upto); stuck = False
                    except Stuck: stuck = True
                    stuck_n += stuck
                    if uk[0] == 'uS':
                        s = uk[1]
                        earlier = any(kd[i] == ('S', s) for i in range(k))
                        asks = s < cap and s in walk(gone, cap, tree, all_, since, upto)[2]
                        want = upto >= u and not earlier and asks
                    else:
                        b = uk[1]; start, end, touched = win[b]
                        want = since <= u <= upto and touched and start <= u <= end
                        if want and not all_: want = not any(key > (b, 0, k) for key, _, _ in vis)
                    if want != stuck:
                        bad += 1
                        if ex is None: ex = (inst, all_, since, upto, "stuck" if stuck else "has a proof", "text says stuck" if want else "text says not stuck")
    return n, stuck_n, bad, ex

if __name__ == "__main__":
    cap, N, E = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]); samples = int(sys.argv[4]) if len(sys.argv) > 4 else 0
    ks = base_kinds(cap); us = [('uE', b) for b in range(cap + 1)] + [('uS', s) for s in range(cap)]; insts = []
    if samples == 0:
        for eps in itertools.combinations_with_replacement(range(1, E + 1), N):
            for kd in itertools.product(ks, repeat=N - 1):
                for k in range(N):
                    for uk in us: insts.append((eps, kd[:k] + (None,) + kd[k:], k, uk))
    else:
        rng = random.Random(int(sys.argv[5]) if len(sys.argv) > 5 else 1)
        for _ in range(samples):
            eps = tuple(sorted(rng.randint(1, E) for _ in range(N))); kd = tuple(rng.choice(ks) for _ in range(N)); insts.append((eps, kd, rng.randrange(N), rng.choice(us)))
    chunk = max(1, len(insts) // 64); jobs = [(cap, E, insts[i:i + chunk]) for i in range(0, len(insts), chunk)]
    with Pool(8) as pool: res = pool.map(check, jobs)
    print("unopenable_char cap=%d N=%d E=%d: %d instances with one unopenable position, %d queries (%d without a proof); queries where the text's characterisation is wrong: %d (must be 0)"
          % (cap, N, E, len(insts), sum(r[0] for r in res), sum(r[1] for r in res), sum(r[2] for r in res)))
    exs = [r[3] for r in res if r[3] is not None]
    if exs: print("  COUNTEREXAMPLE (instance, history?, since, upto, model, text):", exs[0])
