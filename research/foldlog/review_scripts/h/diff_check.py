#!/usr/bin/env python3
"""Compare the real Rust server + verifier (output of `foldlog reviewh diff WORLDS SEED FILE`) with the Python model of the
definition (model.py): for every query, accept/no-proof, the returned entries (newest first), the canonical block and the number
of probes.  Also checks (corollary (2) / experiment item (iii)) that digest t asked for its own state gives the same answer as the
final digest asked with upto = t.

usage: diff_check.py FILE
"""
import sys
from model import *

def main(path):
    worlds = []; cur = None
    for line in open(path):
        a = line.split()
        if a[0] == 'W':
            cur = {'cap': int(a[2]), 'T': int(a[3]), 'P': [], 'Q': []}; worlds.append(cur)
        elif a[0] == 'P':
            kind = None if a[3] == 'N' else (a[3], int(a[4]))
            cur['P'].append((int(a[2]), kind))
        elif a[0] == 'Q':
            cur['Q'].append((int(a[1]), a[2] == '1', int(a[3]), int(a[4]), ' '.join(a[5:])))
    nq = bad = stuck = cross = 0
    for wi, w in enumerate(worlds):
        cap = w['cap']; tree = build_tree(cap); psets = path_sets(tree)
        ep = tuple(p[0] for p in w['P']); kind = tuple(p[1] for p in w['P'])
        assert all(ep[i] <= ep[i + 1] for i in range(len(ep) - 1))
        inst = (ep, kind); final = {}
        for (t, all_, since, upto, res) in w['Q']:
            nq += 1
            try:
                hits, beta, probes, opened, reached = walk(inst, cap, tree, all_, since, upto)
                want = 'beta=%d probes=%d hits=%s' % (beta, len(probes), ','.join('%d:%d' % h for h in hits))
                # the definition itself (not only the traversal)
                V, _, e = visible(inst, cap, psets, upto)
                sel = [(x[1], x[2]) for x in V if x[2] >= since]
                assert list(reversed(hits)) == (sel if all_ else sel[-1:]) and beta == canonical(tree, e)
            except Stuck:
                want = 'none'; stuck += 1
            if want != res:
                bad += 1
                if bad <= 5: print('DISAGREE world', wi, 'digest', t, 'all', all_, 'since', since, 'upto', upto, '\n  rust :', res, '\n  model:', want)
            if t == w['T']:
                final[(all_, since, upto)] = res
        for (t, all_, since, upto, res) in w['Q']:
            if t != w['T']:
                cross += 1
                if final[(all_, since, upto)] != res:
                    bad += 1; print('CROSS-DIGEST DISAGREE world', wi, 'digest', t, (all_, since, upto), res, final[(all_, since, upto)])
    print('%d worlds, %d queries: %d disagreements with the model of the definition (%d queries without a proof on both sides); %d earlier-digest answers compared with the final digest at the same upto'
          % (len(worlds), nq, bad, stuck, cross))
    sys.exit(1 if bad else 0)

if __name__ == '__main__':
    main(sys.argv[1])
