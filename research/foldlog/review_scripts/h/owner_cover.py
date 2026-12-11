#!/usr/bin/env python3
"""Does the owner's monitoring procedure of section 8.3 see everything a reader can be shown?

Written by the author after review H (it uses the referee's model of the definition, model.py; it is not part of the referee's work).
For every instance (positions with epochs and kinds, including invalid and unopenable candidates) and every epoch e:
  READER  = union of the entries returned by every query (newest value or history, any since <= upto <= e) that has a proof;
  OWNER_A = entries returned by the queries of rule (b) as first written: the history of (0, e] if it has a proof, else the newest
            value at every upto in 1..e;
  OWNER_B = the refined rule: for every epoch u in 1..e the history restricted to [u, u]; where that has no proof, the newest value at upto = u.
Reports how often READER is not contained in OWNER_A / OWNER_B, and checks the claim behind the refinement: if the history of
[s, u'] has a proof then so has the history of [u, u] for every s <= u <= u'.

usage: owner_cover.py CAP N E [SAMPLES SEED]      (SAMPLES = 0: all instances with exactly N positions)
"""
import sys, itertools, random
from multiprocessing import Pool
from model import build_tree, path_sets, walk, Stuck

def kinds_for(cap):
    ks = [None] + [('E', b) for b in range(cap + 1)] + [('S', s) for s in range(cap)]
    ks += [('xE', b) for b in range(cap + 1)] + [('xS', s) for s in range(cap)]
    ks += [('uE', b) for b in range(cap + 1)] + [('uS', s) for s in range(cap)]
    return ks

def run(inst, cap, tree, all_, since, upto):
    try: return set(walk(inst, cap, tree, all_, since, upto)[0])
    except Stuck: return None

def check(job):
    cap, E, insts = job; tree = build_tree(cap); n = bad_a = bad_b = bad_sub = stuck_full = 0; ex_a = ex_b = ex_sub = None
    for inst in insts:
        for e in range(1, E + 1):
            n += 1; reader = set(); hist = {}
            for upto in range(1, e + 1):
                for since in range(0, upto + 1):
                    for all_ in (True, False):
                        r = run(inst, cap, tree, all_, since, upto)
                        if all_: hist[(since, upto)] = r
                        if r is not None: reader |= r
            full = hist[(0, e)]; newest = [run(inst, cap, tree, False, 0, u) for u in range(1, e + 1)]
            if full is None: stuck_full += 1
            owner_a = set(full) if full is not None else set().union(*[x for x in newest if x is not None])
            owner_b = set()
            for u in range(1, e + 1):
                h = hist[(u, u)]
                if h is not None: owner_b |= h
                elif newest[u - 1] is not None: owner_b |= newest[u - 1]
            if not reader <= owner_a:
                bad_a += 1
                if ex_a is None: ex_a = (inst, e, sorted(reader - owner_a))
            if not reader <= owner_b:
                bad_b += 1
                if ex_b is None: ex_b = (inst, e, sorted(reader - owner_b))
            for (s, u2), r in hist.items():
                if r is None: continue
                for u in range(max(s, 1), u2 + 1):
                    if hist[(u, u)] is None:
                        bad_sub += 1
                        if ex_sub is None: ex_sub = (inst, (s, u2), u)
    return n, stuck_full, bad_a, bad_b, bad_sub, ex_a, ex_b, ex_sub

if __name__ == "__main__":
    cap, N, E = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]); samples = int(sys.argv[4]) if len(sys.argv) > 4 else 0
    ks = kinds_for(cap); insts = []
    if samples == 0:
        for eps in itertools.combinations_with_replacement(range(1, E + 1), N):
            for kd in itertools.product(ks, repeat=N): insts.append((eps, kd))
    else:
        rng = random.Random(int(sys.argv[5]) if len(sys.argv) > 5 else 1)
        for _ in range(samples):
            eps = tuple(sorted(rng.randint(1, E) for _ in range(N))); insts.append((eps, tuple(rng.choice(ks) for _ in range(N))))
    chunk = max(1, len(insts) // 64); jobs = [(cap, E, insts[i:i + chunk]) for i in range(0, len(insts), chunk)]
    with Pool(8) as pool: res = pool.map(check, jobs)
    n = sum(r[0] for r in res); sf = sum(r[1] for r in res); ba = sum(r[2] for r in res); bb = sum(r[3] for r in res); bs = sum(r[4] for r in res)
    first = lambda i: next((r[i] for r in res if r[i] is not None), None)
    print("owner_cover cap=%d N=%d E=%d: %d instances, %d (instance, epoch) pairs, full history without a proof in %d | reader shown something the owner does not see: rule as first written %d, refined rule %d (must be 0) | a history range with a proof containing an epoch whose own history has none: %d (must be 0)"
          % (cap, N, E, len(insts), n, sf, ba, bb, bs))
    if first(5): print("  example for the rule as first written (instance, epoch, entries missed):", first(5))
    if first(6): print("  COUNTEREXAMPLE for the refined rule:", first(6))
    if first(7): print("  COUNTEREXAMPLE for the sub-range claim:", first(7))
