#!/usr/bin/env python3
"""Exhaustive / random check of the statements of SPEC_8 section 8.3 against the model of the definition (model.py).

usage: check_defs.py CAP N E MODE [SAMPLES SEED]
   MODE = 'core'  : kinds E, S, None                    (definitional statements + traversal)
          'full'  : kinds E, S, xE, xS, uE, uS, None    (adds invalid and unopenable candidates)
   with SAMPLES > 0: that many random instances with N positions (instead of all instances with exactly N positions)
Checks, for every instance and every t <= E:
   P0  b-1 in S+(b), b in S-(b) for b < cap                                  (8.2 "时间窗")
   W   Lemma W:    x (epoch eps <= t) in V^t  <=>  x in V^eps
   ORD ordering lemma: touched b < b' => end(b) <= start(b');  epochs along V^t non-decreasing
   L2  V^e is a prefix of V^e' and equals the entries of V^e' with epoch <= e   (all e <= e')
   L1  for all upto, since, all/newest: an un-stuck traversal returns exactly V^upto restricted to epoch >= since (resp. its last entry)
   L1a (since=0, all): leaves reached = leaves touched, with window [start,end];  probed blocks = nodes on paths to touched leaves
   L1c first leaf reached = canonical block
   ANS "block b is the answer of the search exactly during [start(b), end(b)]": reports how the claim holds (closed vs half-open)
   U   an unopenable position stamped u never blocks a query with upto < u
   U2  if the full history at upto = t' has a proof, so has the full history at every upto = t < t'
   U3  if the full history at upto has a proof, so has the newest value
   (N = 0 with SAMPLES > 0: structured random instances -- seals along the paths to random leaves, ties, duplicates)
"""
import sys, itertools, random
from multiprocessing import Pool
from model import *

def kinds_for(cap, mode):
    ks = [None] + [('E', b) for b in range(cap + 1)] + [('S', s) for s in range(cap)]
    if mode == 'full':
        ks += [('xE', b) for b in range(cap + 1)] + [('xS', s) for s in range(cap)]
        ks += [('uE', b) for b in range(cap + 1)] + [('uS', s) for s in range(cap)]
    return ks

def epochs_iter(N, E):
    # non-decreasing sequences of length N over 1..E
    return itertools.combinations_with_replacement(range(1, E + 1), N)

class Fail(Exception):
    pass

def check_instance(inst, cap, tree, psets, E, stats):
    ep, kind = inst
    N = len(ep)
    V, WIN, EE = {}, {}, {}
    for t in range(0, E + 1):
        V[t], WIN[t], EE[t] = visible(inst, cap, psets, t)
    # W
    for t in range(0, E + 1):
        vt = {x[1] for x in V[t]}
        for k in range(N):
            if ep[k] <= t:
                if (k in vt) != (k in {x[1] for x in V[ep[k]]}):
                    raise Fail(('W', t, k))
    # ORD
    for t in range(0, E + 1):
        tb = sorted(b for b, w in WIN[t].items() if w[2])
        for i in range(len(tb)):
            for j in range(i + 1, len(tb)):
                if not (WIN[t][tb[i]][1] <= WIN[t][tb[j]][0]):
                    raise Fail(('ORD-win', t, tb[i], tb[j]))
        eps = [x[2] for x in V[t]]
        if any(eps[i] > eps[i + 1] for i in range(len(eps) - 1)):
            raise Fail(('ORD-epochs', t))
    # L2
    for e in range(0, E + 1):
        for e2 in range(e, E + 1):
            sub = [x for x in V[e2] if x[2] <= e]
            if sub != V[e] or V[e2][:len(V[e])] != V[e]:
                raise Fail(('L2', e, e2))
    # ANS: canonical block at the end of epoch t  vs  windows computed from the final e(.)
    efin = EE[E]
    for t in range(0, E + 1):
        et = {s: (v if v <= t else INF) for s, v in efin.items()}
        if et != EE[t]:
            raise Fail(('e_t', t))                      # e_t(s) = e(s) if <= t else inf  (Lemma W, first sentence of the proof)
        beta = canonical(tree, et)
        for b, (st, en, tch) in WIN[E].items():
            closed = tch and st <= t <= en
            half = tch and st <= t < en
            if (beta == b) != half:
                raise Fail(('ANS-halfopen', t, b))
            if (beta == b) != closed:
                stats['ans_closed_differs'] += 1
    # L1
    isu = lambda kd: any(l[0][0] == 'u' for l in lst(kd))
    has_u = any(isu(k) for k in kind)
    umin = min([ep[k] for k in range(N) if isu(kind[k])], default=INF)
    HIST = {}
    for upto in range(0, E + 1):
        res = {}
        for since in range(0, upto + 2):
            want = [(x[1], x[2]) for x in V[upto] if x[2] >= since]
            for all_ in (True, False):
                try:
                    hits, beta, probes, opened, reached = walk(inst, cap, tree, all_, since, upto)
                except Stuck:
                    res[(since, all_)] = None
                    if upto < umin:
                        raise Fail(('U', upto, since, all_))
                    stats['stuck'] += 1
                    continue
                res[(since, all_)] = hits
                got = list(reversed(hits))
                if all_:
                    if got != want:
                        raise Fail(('L1-all', upto, since, got, want))
                else:
                    if got != want[-1:]:
                        raise Fail(('L1-new', upto, since, got, want))
                if beta != canonical(tree, EE[upto]):
                    raise Fail(('L1c', upto, since, all_, beta))
                if all_ and since == 0:
                    tw = {(b, w[0], w[1]) for b, w in WIN[upto].items() if w[2]}
                    if set(reached) != tw or len(reached) != len(tw):
                        raise Fail(('L1a', upto, reached, tw))
                    if [r[0] for r in reached] != sorted([r[0] for r in reached], reverse=True):
                        raise Fail(('L1d-leaf-order', upto))
                    need = set()
                    for b, w in WIN[upto].items():
                        if w[2]:
                            need |= set(psets[b][0]) | set(psets[b][1]) | {b}
                    if set(probes) != need or len(probes) != len(need):
                        raise Fail(('L1-probes', upto, probes, need))
        HIST[upto] = res[(0, True)]
        if res[(0, True)] is not None and res[(0, False)] is None:
            raise Fail(('U3', upto))                    # a full-history proof exists but no newest-value proof
        if has_u:
            # availability facts (not claims of the text): which readers are blocked
            if res[(0, False)] is not None and res[(0, True)] is None:
                stats['newest_ok_history_stuck'] += 1
            if res[(0, False)] is None and any(res[(s, True)] is not None for s in range(1, upto + 1)):
                stats['newest_stuck_monitor_ok'] += 1
    # U2: if the full history at upto = t' can be proven, so can the full history at every earlier upto = t
    for t2 in range(0, E + 1):
        if HIST[t2] is not None:
            for t in range(0, t2):
                if HIST[t] is None:
                    raise Fail(('U2', t, t2))
    stats['n'] += 1

def structured(rnd, cap, tree, psets, E, mode):
    """A random instance with deep structure: seals along the paths to a few random leaves (random, possibly out-of-order and tied
    epochs), duplicate seal candidates, entries biased to those leaves; in 'full' mode also invalid and unopenable candidates."""
    items = []                                          # (epoch, kind)
    leaves = [rnd.randint(0, cap) for _ in range(rnd.randint(1, 3))]
    for b in leaves:
        plus, minus = psets[b]
        for s_ in plus:
            if rnd.random() < 0.9: items.append((rnd.randint(1, E), ('S', s_)))
            if rnd.random() < 0.2: items.append((rnd.randint(1, E), ('S', s_)))        # a second candidate
        for s_ in minus:
            if rnd.random() < 0.35: items.append((rnd.randint(1, E), ('S', s_)))
        for _ in range(rnd.randint(0, 3)):
            items.append((rnd.randint(1, E), ('E', b)))
    for _ in range(rnd.randint(0, 3)):
        items.append((rnd.randint(1, E), ('E', rnd.randint(0, cap))))
    for _ in range(rnd.randint(0, 2)):
        items.append((rnd.randint(1, E), ('S', rnd.randrange(cap))))
    if mode == 'full':
        for _ in range(rnd.randint(0, 3)):
            k = rnd.choice(['xE', 'xS', 'uE', 'uS'])
            items.append((rnd.randint(1, E), (k, rnd.randint(0, cap) if k[1] == 'E' else rnd.randrange(cap))))
    rnd.shuffle(items); items.sort(key=lambda x: x[0])   # positions: by epoch, random order inside an epoch
    return tuple(x[0] for x in items), tuple(x[1] for x in items)

def multi(rnd, cap, tree, psets, E):
    """Like `structured`, but about 40% of the positions are listed under a second tag of the label as well (a collision of two of
    the label's tags: tau_b = sigma_s, tau_b = tau_b', sigma_s = sigma_s' with different blocks; tau_b and sigma_b never collide).
    The leaf has one role, so it is valid under at most one tag; an unopenable leaf is unopenable under both."""
    ep, kind = structured(rnd, cap, tree, psets, E, 'full')
    kind = list(kind)
    for k in range(len(kind)):
        if rnd.random() < 0.45:
            name, blk = kind[k]
            oseal = rnd.random() < 0.5
            ob = rnd.randrange(cap) if oseal else rnd.randint(0, cap)
            if ob == blk: continue
            kind[k] = ((name, blk), (('u' if name[0] == 'u' else 'x') + ('S' if oseal else 'E'), ob))
    return ep, tuple(kind)

def new_stats():
    return {'n': 0, 'stuck': 0, 'ans_closed_differs': 0, 'newest_ok_history_stuck': 0, 'newest_stuck_monitor_ok': 0}

def run_chunk(args):
    cap, N, E, mode, first, samples, seed = args
    tree = build_tree(cap); psets = path_sets(tree)
    for b in range(cap):
        assert b in psets[b][1] and (b == 0 or (b - 1) in psets[b][0]), 'P0'
    assert (cap - 1) in psets[cap][0] and psets[cap][1] == (), 'P0cap'
    ks = kinds_for(cap, mode); stats = new_stats()
    try:
        if samples:
            rnd = random.Random(seed)
            for _ in range(samples):
                if N == 0:                              # N = 0 selects the structured generator ('multi': with tag collisions)
                    inst = multi(rnd, cap, tree, psets, E) if mode == 'multi' else structured(rnd, cap, tree, psets, E, mode)
                    check_instance(inst, cap, tree, psets, E, stats); continue
                ep = tuple(sorted(rnd.randint(1, E) for _ in range(N)))
                # bias towards relevant kinds
                kind = tuple(rnd.choice(ks) if rnd.random() < 0.85 else None for _ in range(N))
                check_instance((ep, kind), cap, tree, psets, E, stats)
        else:
            for ep in epochs_iter(N, E):
                for rest in itertools.product(ks, repeat=N - 1):
                    check_instance((ep, (first,) + rest), cap, tree, psets, E, stats)
    except Fail as f:
        return ('FAIL', f.args, None)
    return ('ok', None, stats)

if __name__ == '__main__':
    cap, N, E, mode = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
    samples = int(sys.argv[5]) if len(sys.argv) > 5 else 0
    seed = int(sys.argv[6]) if len(sys.argv) > 6 else 1
    ks = kinds_for(cap, mode)
    if samples:
        jobs = [(cap, N, E, mode, None, samples // 8, seed * 1000 + i) for i in range(8)]
    else:
        jobs = [(cap, N, E, mode, k, 0, 0) for k in ks]
    tot = new_stats(); bad = []
    with Pool(8) as pool:
        for r in pool.imap_unordered(run_chunk, jobs):
            if r[0] == 'FAIL':
                bad.append(r[1])
            else:
                for k, v in r[2].items(): tot[k] += v
    print(f'cap={cap} N={N} E={E} mode={mode} samples={samples}: instances={tot["n"]} failures={len(bad)}')
    print('  stats:', tot)
    for b in bad[:5]:
        print('  FAIL', b)
