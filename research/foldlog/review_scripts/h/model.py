#!/usr/bin/env python3
"""Reference model of the DEFINITION in SPEC_8 section 8.2 (reader's rule), written from the text only.

An instance (for one fixed label L) is a list of log positions 0..N-1.  Position k carries
    ep[k]   : the epoch the auditor stamped on its triple (non-decreasing in k, >= 1)      [Lemma A]
    kind[k] : what the position is for label L:
        ('E', b)  listed under tau_b,   leaf opens to a valid ordinary entry of block b (role 2b, right label/epoch/pos)
        ('S', s)  listed under sigma_s, leaf opens to a valid sealing entry of block s (role 2s+1, ...)
        ('xE', b) listed under tau_b,   leaf opens but is NOT valid there (wrong label / epoch / pos / role)
        ('xS', s) listed under sigma_s, leaf opens but is NOT valid there
        ('uE', b) listed under tau_b,   leaf cannot be opened (leaf(k) undefined)
        ('uS', s) listed under sigma_s, leaf cannot be opened
        None      not listed under any tag of L
Blocks are 0..cap (cap = block cap, a power of two); seal candidates of blocks >= cap are never read.
"""
INF = float('inf')
MUT = set()        # mutation switches, used only by mutants.py to show that the checks can fail

def lst(kd):
    """listings of a position: () | ((name, block),) | several (when two tags of the label collide, e.g. tau_b = sigma_s)"""
    if kd is None: return ()
    if isinstance(kd[0], tuple): return kd
    return (kd,)

# ---------------------------------------------------------------- search tree (8.2 "搜索树")
def build_tree(cap):
    """('node', s, left, right) | ('leaf', b).  Asks 0,1,3,7,...,2^k-1 until an unsealed one (or the cap), then bisects."""
    def bis(lo, hi):                       # answer in (lo, hi]
        if hi - lo == 1:
            return ('leaf', hi)
        mid = (lo + hi) // 2
        return ('node', mid, bis(lo, mid), bis(mid, hi))
    def exp(k):
        g = (1 << k) - 1
        if g >= cap:
            return ('leaf', cap)
        below = ('leaf', 0) if k == 0 else bis((1 << (k - 1)) - 1, g)
        return ('node', g, below, exp(k + 1))
    return exp(0)

def path_sets(tree):
    """leaf b -> (S_plus, S_minus): nodes where the root-to-b path turns right / left."""
    out = {}
    def rec(t, plus, minus):
        if t[0] == 'leaf':
            out[t[1]] = (tuple(plus), tuple(minus)); return
        _, s, left, right = t
        rec(left, plus, minus + [s]); rec(right, plus + [s], minus)
    rec(tree, [], [])
    return out

# ---------------------------------------------------------------- the definition
def seal_of(inst, cap, s, t):
    """seal(s) using only triples with epoch <= t: the first (by position) valid sealing leaf listed under sigma_s.  -> (pos, epoch) | None"""
    if s >= cap:
        return None
    ep, kind = inst
    for k in range(len(ep)):
        if ep[k] <= t and ('S', s) in lst(kind[k]):
            return (k, ep[k])
    return None

def visible(inst, cap, psets, t):
    """V^t(L) by the definition: list of (key, pos, epoch) sorted by key = (block, is_seal, pos).  Also the windows."""
    ep, kind = inst
    e = {}
    seals = {}
    for s in range(cap):
        sl = seal_of(inst, cap, s, t)
        seals[s] = sl
        e[s] = sl[1] if sl else INF
    win = {}
    out = []
    for b, (plus, minus) in psets.items():
        start = max([e[s] for s in plus], default=0)
        end = min([e[s] for s in minus], default=INF)
        touched = all(e[s] < INF for s in plus) and start <= end
        win[b] = (start, end, touched)
        if not touched:
            continue
        for k in range(len(ep)):
            if ep[k] <= t and ('E', b) in lst(kind[k]) and start <= ep[k] <= end:
                out.append(((b, 0, k), k, ep[k]))
        if b >= 1 and seals[b - 1] is not None and (e[b - 1] == start or 'seal_always' in MUT):
            k = seals[b - 1][0]
            out.append(((b - 1, 1, k), k, ep[k]))
    out.sort()
    return out, win, e

def canonical(tree, e):
    t = tree
    while t[0] == 'node':
        t = t[3] if e[t[1]] < INF else t[2]
    return t[1]

# ---------------------------------------------------------------- the reader's traversal (8.2 "查询"), written from the text
class Stuck(Exception):
    pass

def walk(inst, cap, tree, all_, since, upto):
    """Depth-first, newer side first, carrying the window.  Returns (hits newest first as (pos, epoch), first leaf reached,
    list of probed blocks in order, list of opened positions in order, leaves reached with their windows).
    Raises Stuck if the reader has to open a position that cannot be opened."""
    ep, kind = inst
    seen = {}
    probes, opened, reached, hits = [], [], [], []
    state = {'done': False, 'beta': None}

    def cands(b):
        sc = [k for k in range(len(ep)) if any(l[1] == b and l[0] in ('S', 'xS', 'uS') for l in lst(kind[k]))]
        ec = [k for k in range(len(ep)) if any(l[1] == b and l[0] in ('E', 'xE', 'uE') for l in lst(kind[k]))]
        return sc, ec

    def open_(k, b, seal):
        opened.append(k)
        name = [l[0] for l in lst(kind[k]) if l[1] == b and (l[0][-1] == 'S') == seal][0]
        if name[0] == 'u':
            raise Stuck(k)
        return name in ('E', 'S')                  # valid under THIS tag (the role in the leaf matches it)?

    def probe(b):
        if b in seen:
            return seen[b][0]
        probes.append(b)
        sc, ec = cands(b)
        seal = None
        if b < cap:
            for k in sc:                           # oldest first
                if ep[k] > upto:
                    continue
                if open_(k, b, True):
                    seal = (k, ep[k]); break
        seen[b] = (seal, [k for k in ec if ep[k] <= upto])
        return seal

    def leaf(b, start, end):
        if state['beta'] is None:
            state['beta'] = b
        reached.append((b, start, end))
        probe(b)
        for k in reversed(seen[b][1]):             # newest first
            if ep[k] < max(start, since) or ep[k] > end:
                continue
            if open_(k, b, False):
                hits.append((k, ep[k]))
                if not all_:
                    state['done'] = True; return
        if b > 0:
            sl = seen[b - 1][0]
            if sl is not None and sl[1] == start and sl[1] >= since:
                hits.append(sl)
                if not all_:
                    state['done'] = True

    def rec(t, start, end):
        if t[0] == 'leaf':
            leaf(t[1], start, end); return
        if state['done'] or end < since:
            return
        _, s, left, right = t
        sl = probe(s)
        if sl is not None:
            e = sl[1]
            if 'walk_left_first' in MUT:
                if start <= e:
                    enter(left, start, min(end, e))
                if not state['done'] and e <= end:
                    enter(right, max(start, e), end)
            else:
                if (e < end) if 'walk_strict' in MUT else (e <= end):
                    enter(right, max(start, e), end)
                if not state['done'] and start <= e:
                    enter(left, start, min(end, e))
        else:
            enter(left, start, end)

    def enter(t, start, end):
        # "窗的上端早于 since 的子树不进入" -- applied to every subtree, leaves included
        if state['done'] or end < since:
            return
        rec(t, start, end)

    enter(tree, 0, INF)
    return hits, state['beta'], probes, opened, reached
