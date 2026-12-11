#!/usr/bin/env python3
# Small-model check of the v5 relations and reader rule (research/foldlog/t2/DESIGN_V5.md).
# Relations only, toy parameters, no proof system. Not a proof, not a measurement.
# The server is modelled as choosing the directory tables freely; we enumerate ALL directory tables
# over a small universe and ask which ones the relations accept.
import bisect, itertools, random
from collections import Counter

NL, LB = 2, 2
C = (1 << LB) - 1
CAP = 4                                    # cells per directory table (toy)

# T1 cell (the fields that matter here): (limbs, vh, e, s); rho is the identity on these fields.
def rho(c): return c
def key(x): return x[0]

def image_eq(S, T1):
    """Relation 3.2: occupied cells of S (with their occupancy weights) = image of the T1 level."""
    lhs = Counter()
    for x, occ in S:
        if occ: lhs[x] += occ
    return {k: v for k, v in lhs.items() if v} == dict(Counter(rho(c) for c in T1))

def order_ok(S):
    """Relation 3.3: occ boolean and non-increasing, unoccupied cells hold the sentinel, keys non-decreasing."""
    for r, (x, occ) in enumerate(S):
        if occ not in (0, 1): return False
        if not occ and key(x) != (C,) * NL: return False
        if r + 1 < len(S):
            y, occ2 = S[r + 1]
            if occ2 and not occ: return False
            if not key(x) <= key(y): return False
    return True

def read_layer(S, r1, r2, a, b):
    T = len(S)
    if not (0 <= r1 <= r2 + 1 <= T): return None
    for r in range(max(r1 - 1, 0), min(r2 + 1, T - 1) + 1):
        if S[r][1] not in (0, 1): return None
    if r1 != 0 and not (S[r1 - 1][1] == 1 and key(S[r1 - 1][0]) < a): return None
    if r2 != T - 1 and S[r2 + 1][1] == 1 and not key(S[r2 + 1][0]) > b: return None
    out = []
    for r in range(r1, r2 + 1):
        x, occ = S[r]
        if occ != 1 or not (a <= key(x) <= b): return None
        out.append(x)
    return out

def main():
    rng = random.Random(3)
    keys = list(itertools.product(range(1 << LB), repeat=NL))
    # payload universe kept tiny so that ALL directory tables can be enumerated
    payloads = [(0, 1, 0), (1, 1, 1)]                      # (vh, e, s)
    cells = [(k,) + p for k in keys for p in payloads]     # 32 possible directory cells
    # 1. Enumerate EVERY directory table of CAP cells over a small cell universe (5 cells, including one whose
    #    key equals the sentinel), with occupancy weights in {0, 1, 2}, for every T1 level of size <= 3 over the
    #    same universe. Count the tables accepted by (image_eq and order_ok). The claim: the accepted ones are
    #    exactly the sorted, dense, weight-1 copies of the image.
    small = [((0, 1), 0, 1, 0), ((0, 1), 1, 1, 1), ((1, 0), 0, 1, 0), ((C, C), 0, 1, 0), ((C, C), 1, 1, 1)]
    empty = (((C,) * NL, 0, 0, 0), 0)
    slot_choices = [(c, o) for c in small for o in (1, 2)] + [empty]
    tot = acc = wrong = levels_n = 0
    for n in range(0, 4):
        for T1 in itertools.combinations_with_replacement(small, n):
            levels_n += 1
            want = Counter(T1)
            for S in itertools.product(slot_choices, repeat=CAP):
                tot += 1
                if image_eq(S, T1) and order_ok(S):
                    acc += 1
                    occ_cells = [x for x, o in S if o]
                    k_ = len(occ_cells)
                    if (Counter(occ_cells) != want or any(o != 1 for _, o in S[:k_]) or any(o for _, o in S[k_:])
                            or [key(x) for x in occ_cells] != sorted(key(x) for x in occ_cells)):
                        wrong += 1
    print(f"{levels_n} T1 levels x all {len(slot_choices)}^{CAP} directory tables = {tot} pairs; accepted by image + order relations: {acc}; "
          f"accepted but not a sorted dense weight-1 copy of the image: {wrong}")
    # 2. Reader rule on accepted tables: every accepted (r1, r2) returns exactly the image cells with key in [a, b]
    bad = accepted = honest_rej = 0
    for trial in range(400):
        T1 = [rng.choice(cells) for _ in range(rng.randint(0, CAP))]
        occ_cells = sorted(T1, key=key)
        S = [(x, 1) for x in occ_cells] + [(((C,) * NL, 0, 0, 0), 0)] * (CAP - len(occ_cells))
        assert image_eq(S, T1) and order_ok(S)
        a, b = sorted((rng.choice(keys), rng.choice(keys)))
        want = sorted(x for x in T1 if a <= key(x) <= b)
        ks = [key(x) for x in occ_cells]
        hr1, hr2 = bisect.bisect_left(ks, a), bisect.bisect_right(ks, b) - 1
        if read_layer(S, hr1, hr2, a, b) is None: honest_rej += 1
        for r1 in range(-1, CAP + 3):
            for r2 in range(-2, CAP + 3):
                got = read_layer(S, r1, r2, a, b)
                if got is not None:
                    accepted += 1
                    if sorted(got) != want: bad += 1
    print(f"reader rule on 400 accepted tables: accepted (r1, r2) choices {accepted}, wrong answers {bad}, honest bounds rejected {honest_rej}")
    # 3. Multi-level: range answer over all levels = image of all T1 cells with key in range; point-visible cells are included
    miss = extra = q = 0
    for trial in range(300):
        levels = [[rng.choice(cells) for _ in range(rng.randint(0, CAP))] for _ in range(3)]
        tables = []
        for T1 in levels:
            oc = sorted(T1, key=key)
            tables.append([(x, 1) for x in oc] + [(((C,) * NL, 0, 0, 0), 0)] * (CAP - len(oc)))
        a, b = sorted((rng.choice(keys), rng.choice(keys)))
        ans = Counter()
        for S in tables:
            ks = [key(x) for x, o in S if o]
            ans.update(read_layer(S, bisect.bisect_left(ks, a), bisect.bisect_right(ks, b) - 1, a, b))
        want = Counter(x for T1 in levels for x in T1 if a <= key(x) <= b)
        q += 1; miss += (want - ans != Counter()); extra += (ans - want != Counter())
    print(f"multi-level range answers: {q} queries, answers missing a cell {miss}, answers with an extra cell {extra}")
    # 4. Forged directory tables for one fixed level (expected: rejected by image_eq or order_ok)
    T1 = [((0, 1), 0, 1, 0), ((1, 0), 1, 1, 1), ((1, 0), 0, 1, 0)]
    honest = [(x, 1) for x in sorted(T1, key=key)] + [(((C,) * NL, 0, 0, 0), 0)]
    forged = {
        "drop a cell": honest[:2] + [honest[3], honest[3]],
        "move a cell to another key": [(((2, 2),) + honest[0][0][1:], 1)] + honest[1:],
        "change a value hash": [honest[0], ((honest[1][0][0], 1 - honest[1][0][1]) + honest[1][0][2:], 1)] + honest[2:],
        "one cell with occ=2 standing for two equal cells": None,
        "unsorted": [honest[1], honest[0]] + honest[2:],
        "occupied cell after an empty one": [honest[0], honest[3], honest[1], honest[2]],
    }
    T1b = [((3, 3), 0, 1, 0), ((3, 3), 0, 1, 0)]            # two equal cells whose key equals the sentinel
    forged["one cell with occ=2 standing for two equal cells"] = [(T1b[0], 2)] + [(((C,) * NL, 0, 0, 0), 0)] * 3
    for name, S in forged.items():
        ref = T1b if name.startswith("one cell with occ=2") else T1
        print(f"forged '{name}': image relation holds {image_eq(S, ref)}, order relations hold {order_ok(S)}")

if __name__ == "__main__":
    main()
