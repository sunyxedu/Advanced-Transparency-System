#!/usr/bin/env python3
"""Probe count of the reader for an honest writer, for every canonical block beta at several caps: the newest-value query must
probe 1 (beta=0), 2*ceil(log2(beta+1)) (1<=beta<cap) or log2(cap)+2 (beta=cap); a history query visits every touched leaf and
probes more (e.g. beta=4, cap=8: 7 probes).
usage: probe_count.py
"""
import math
import model

for cap in (8, 16, 64):
    tree = model.build_tree(cap)
    bad = []
    for beta in range(0, cap + 1):
        items = []
        for b in range(cap):
            items.append((b + 1, ('E', b)))
            if b < beta:
                items.append((b + 2, ('S', b)))
        items.append((cap + 1, ('E', cap)))
        inst = (tuple(e for e, _ in items), tuple(k for _, k in items))
        probes = len(model.walk(inst, cap, tree, False, 0, cap + 1)[2])          # newest value: stops at the first visible entry
        want = 1 if beta == 0 else ((cap.bit_length() - 1) + 2 if beta == cap else 2 * math.ceil(math.log2(beta + 1)))
        if probes != want:
            bad.append((beta, probes, want))
    hist = len(model.walk(inst, cap, tree, True, 0, cap + 1)[2])                 # history of the last instance built
    print("cap=%2d: newest-value probes match the formula for every beta 0..cap: %s %s (history at beta=%d probes %d)"
          % (cap, not bad, bad[:6], cap, hist))
