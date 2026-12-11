#!/usr/bin/env python3
"""The forged-seal recipe of 8.3 capability 2 ("seal every right-turn node of the target except block 0 in one epoch, block 0 in
the next") from a state where block 0 is already sealed, and a placement that works there (decreasing block order, one per epoch).
Model level; cap=4, c=3, one epoch per entry.
usage: forged_recipe.py
"""
import model

cap = 4
tree = model.build_tree(cap)
ps = model.path_sets(tree)


def inst_of(items):
    items = sorted(items)
    return (tuple(e for e, _ in items), tuple(k for _, k in items))


def vis(inst, upto):
    v, win, e = model.visible(inst, cap, ps, upto)
    return tuple(x[0] for x in v), model.canonical(tree, e)


def honest(n):                       # n owner entries, one per epoch, c=3: the 3rd entry of a block is its seal
    items = []
    ep = block = cnt = 0
    for _ in range(n):
        ep += 1
        cnt += 1
        items.append((ep, ('S', block) if cnt == 3 else ('E', block)))
        if cnt == 3:
            block += 1
            cnt = 0
    return items


for n, target in ((2, 3), (3, 3)):
    H = honest(n)
    instH = inst_of(H)
    uptoH = max(ep for ep, _ in H)
    VH, bH = vis(instH, uptoH)
    right = [s for s in ps[target][0] if s != 0]
    # the text's recipe: all right-turn nodes except block 0 in ONE epoch, block 0 in the next
    items = list(H) + [(uptoH + 1, ('S', s)) for s in right] + [(uptoH + 2, ('S', 0))]
    V, b = vis(inst_of(items), uptoH + 2)
    print("n=%d (block 0 %s), target %d, right-turn nodes %s:" % (n, "sealed" if bH else "unsealed", target, right))
    print("  recipe keeps V=%s (gained %s); beta %d -> %d" % (V == VH, sorted(set(V) - set(VH)), bH, b))
    # decreasing block order, one seal per epoch (block 0 last, only if it has no valid seal yet): works in both states
    items = list(H)
    ep = uptoH
    for s in sorted(right + ([0] if not bH else []), reverse=True):
        ep += 1
        items.append((ep, ('S', s)))
    V2, b2 = vis(inst_of(items), ep)
    print("  decreasing order, one per epoch: keeps V=%s; beta %d -> %d" % (V2 == VH, bH, b2))
