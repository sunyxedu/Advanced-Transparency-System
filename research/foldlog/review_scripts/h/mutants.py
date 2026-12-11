#!/usr/bin/env python3
"""Sanity of the checker: each mutation of the definition / traversal / hypotheses must be caught by check_defs on small instances.
   unsorted        : drop Lemma A's "position order = epoch order" (epochs of positions arbitrary)
   seal_always     : sealing entry of block b-1 visible whenever block b is touched (drop "e(b-1) = start(b)")
   walk_left_first : traversal visits the older side first
   walk_strict     : traversal enters the newer side only if e < end (ties dropped)
usage: mutants.py
"""
import itertools
import model, check_defs
from model import *

def first_failure(cap, N, E, mode, unsorted=False):
    tree = build_tree(cap); psets = path_sets(tree); ks = check_defs.kinds_for(cap, mode); n = 0
    eps = itertools.product(range(1, E + 1), repeat=N) if unsorted else check_defs.epochs_iter(N, E)
    for ep in eps:
        for kind in itertools.product(ks, repeat=N):
            n += 1
            try:
                check_defs.check_instance((tuple(ep), kind), cap, tree, psets, E, check_defs.new_stats())
            except check_defs.Fail as f:
                return n, (ep, kind), f.args
    return n, None, None

for name, kw in [('(none)', {}), ('unsorted', {'unsorted': True}), ('seal_always', {}), ('walk_left_first', {}), ('walk_strict', {})]:
    model.MUT.clear()
    if name in ('seal_always', 'walk_left_first', 'walk_strict'): model.MUT.add(name)
    cap = 4 if name == 'walk_strict' else 2          # a node with a finite window end needs a bisection node: cap >= 4
    n, inst, why = first_failure(cap, 4, 1, 'core', **kw) if name == 'walk_strict' else first_failure(cap, 3, 3, 'core', **kw)   # (leaf 3 of cap 4 needs four seals)
    print('mutation %-16s: %s' % (name, 'no failure in %d instances' % n if inst is None else 'caught after %d instances: check %s fails on epochs=%s kinds=%s' % (n, why[0], inst[0], inst[1])))
